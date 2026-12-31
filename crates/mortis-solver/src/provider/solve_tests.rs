use std::path::PathBuf;

use super::*;
use crate::intern::BranchItem;
use crate::provider::exclude::ResolveFilters;
use crate::sets::SetExpansionCache;
use crate::universe::{PortageUniverse, UniverseOptions};
use mortis_plan::ResolveRequest;
use mortis_pms::{DepAtom, Slot, parse_keywords};
use mortis_store::cache::{RepoIndex, parse_md5_cache_entry};
use mortis_store::config::{PortageConfig, PortageSetExpander, RepoConfig};
use mortis_store::packages::{BinpkgEntry, BinpkgIndex};
use mortis_store::vdb::VdbIndex;
use resolvo::Requirement;

fn base_config() -> PortageConfig {
    let mut cfg = PortageConfig::default();
    cfg.vars.insert("ARCH".into(), "amd64".into());
    cfg.vars.insert("ACCEPT_KEYWORDS".into(), "amd64".into());
    cfg.vars.insert("ACCEPT_LICENSE".into(), "*".into());
    cfg.repos.push(RepoConfig {
        name: "gentoo".into(),
        location: PathBuf::from("/repo"),
        priority: 0,
        ..Default::default()
    });
    cfg
}

fn push_repo(repos: &mut RepoIndex, cpv: &str, slot: &str, rdepend: &str) {
    let idx = repos.packages.len();
    let parsed_cpv: mortis_pms::Cpv = cpv.parse().unwrap();
    let body = format!("EAPI=8\nSLOT={slot}\nKEYWORDS=amd64\nLICENSE=MIT\nRDEPEND={rdepend}\n");
    let p = parse_md5_cache_entry(&parsed_cpv, "gentoo", &body).unwrap();
    repos.by_cpn.entry(p.cpn.clone()).or_default().push(idx);
    repos.packages.push(p);
}

#[test]
fn solve01_multislot_rank_demotes_unverified_binpkg_before_layer3a() {
    let cfg = base_config();
    let mut repos = RepoIndex::default();
    push_repo(&mut repos, "dev-libs/foo-1.0", "1", "");

    let b2_cpv: mortis_pms::Cpv = "dev-libs/foo-2.0".parse().unwrap();
    let b2 = BinpkgEntry {
        cpn: b2_cpv.cpn(),
        path: PathBuf::from(format!("{}-1.gpkg.tar", b2_cpv.pf())),
        cpv: b2_cpv,
        slot: "2".parse::<Slot>().unwrap(),
        build_id: Some(1),
        build_time: 10,
        mtime: Some(10),
        size: Some(1024),
        digests: Default::default(),
        base_uri: None,
        cross_origin_uri: false,
        binhost: None,
        is_remote: false,
        verify_signature: None,
        chost: None,
        repo: "gentoo".into(),
        eapi: "8".into(),
        keywords: parse_keywords("amd64").unwrap(),
        iuse: Vec::new(),
        iuse_effective: None,
        use_enabled: Default::default(),
        rdepend: String::new(),
        idepend: String::new(),
        pdepend: String::new(),
        depend: String::new(),
        bdepend: String::new(),
        license: "MIT".into(),
        restrict: String::new(),
        properties: String::new(),
        defined_phases: Vec::new(),
    };
    let mut binpkgs = BinpkgIndex::default();
    binpkgs.by_cpn.insert(b2.cpn.clone(), vec![0]);
    binpkgs.packages.push(b2);

    let vdb = VdbIndex::default();
    let req = ResolveRequest {
        targets: vec!["dev-libs/foo".into()],
        upgrade: mortis_plan::UpgradePolicy {
            update: true,
            ..Default::default()
        },
        binpkg: mortis_plan::BinpkgPolicy {
            usepkg: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let (filters, _) = ResolveFilters::from_request(&req).unwrap();
    let mut set_cache = SetExpansionCache::new(&PortageSetExpander);
    let uni = PortageUniverse::from_parts(
        &cfg,
        &repos,
        &vdb,
        None,
        &binpkgs,
        None,
        None,
        UniverseOptions {
            propagate_binpkg_header: false,
            dynamic_deps: true,
        },
    );
    let env = SolveEnv::build(&uni, &req, filters, &mut set_cache).unwrap();
    let soundness = SoundnessState::default();
    let provider = PortageProvider::new(&env, &soundness);
    let atom = GroundedAtom::from_dep_atom(
        &"dev-libs/foo".parse::<DepAtom>().unwrap(),
        &Default::default(),
    );
    let (gid, _) = provider.state.borrow_mut().arena.alloc_multislot_atom(
        None,
        atom.clone(),
        &["2".to_owned(), "1".to_owned()],
    );
    let branches: Vec<(SolvableId, Option<SolvableId>, Vec<BranchItem>, usize)> = {
        let st = provider.state.borrow();
        st.arena.any_of_groups[gid as usize]
            .branches
            .iter()
            .filter_map(|&sid| match &st.arena.solvables[sid.to_index()] {
                SolvableEntry::AnyOfBranch {
                    owner_sid,
                    items,
                    branch_idx,
                    ..
                } => Some((sid, *owner_sid, items.clone(), *branch_idx)),
                _ => None,
            })
            .collect()
    };
    let ranked = provider.rank_multislot_branches(&atom, &branches);
    let top_label = match &provider.state.borrow().arena.solvables[ranked[0].to_index()] {
        SolvableEntry::AnyOfBranch { label, .. } => label.clone(),
        _ => unreachable!(),
    };
    assert_eq!(
        top_label, "dev-libs/foo:1",
        "verified repo slot :1 must outrank unverified binpkg slot :2 BEFORE Layer 3A runs"
    );
}

#[test]
fn solve02_unsat_prefix_len_monotonicity_and_evaded_groups_clear() {
    let cfg = base_config();
    let mut repos = RepoIndex::default();
    push_repo(&mut repos, "app-misc/a-1.0", "0", "");
    push_repo(&mut repos, "app-misc/b-1.0", "0", "");
    push_repo(&mut repos, "app-misc/c-1.0", "1", "!dev-libs/t:2");
    push_repo(&mut repos, "app-misc/c-2.0", "2", "");
    push_repo(&mut repos, "dev-libs/t-1.0", "1", "");
    push_repo(&mut repos, "dev-libs/t-2.0", "2", "");

    let vdb = VdbIndex::default();
    let binpkgs = BinpkgIndex::default();
    let req = ResolveRequest {
        targets: vec!["app-misc/a".into()],
        upgrade: mortis_plan::UpgradePolicy {
            update: true,
            deep: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let (filters, _) = ResolveFilters::from_request(&req).unwrap();
    let mut set_cache = SetExpansionCache::new(&PortageSetExpander);
    let uni = PortageUniverse::from_parts(
        &cfg,
        &repos,
        &vdb,
        None,
        &binpkgs,
        None,
        None,
        UniverseOptions {
            propagate_binpkg_header: false,
            dynamic_deps: true,
        },
    );
    let env = SolveEnv::build(&uni, &req, filters, &mut set_cache).unwrap();
    let soundness = SoundnessState::default();
    let provider = PortageProvider::new(&env, &soundness);

    let ga =
        |s: &str| GroundedAtom::from_dep_atom(&s.parse::<DepAtom>().unwrap(), &Default::default());

    // (1) Direct `unsat_prefix_len` monotonicity check (Major #4):
    //     Proving prefix `k=1` (`[b0]`) UNSAT skips `pos == 1` (`<= 1`) yet
    //     still allows tightening when shifted to `pos == 2` (`> 1`).
    let (gid3, b0, b1, b2) = {
        let mut st = provider.state.borrow_mut();
        let (gid, _) = st.arena.alloc_any_of(
            None,
            vec![
                (
                    vec![BranchItem::Atom(Box::new(ga("app-misc/a")))],
                    "b0".into(),
                ),
                (
                    vec![BranchItem::Atom(Box::new(ga("app-misc/b")))],
                    "b1".into(),
                ),
                (
                    vec![BranchItem::Atom(Box::new(ga("app-misc/b")))],
                    "b2".into(),
                ),
            ],
        );
        let bs = st.arena.any_of_groups[gid as usize].branches.clone();
        st.arena.any_of_groups[gid as usize].ranked = bs.clone();
        (gid, bs[0], bs[1], bs[2])
    };
    let mut unsat_prefix = HashMap::new();
    unsat_prefix.insert(gid3, 1usize);
    let empty = HashSet::new();
    let empty_atoms = HashSet::new();
    assert!(
        provider
            .find_tightenable_choice(&[b0], &unsat_prefix, &empty, &empty_atoms)
            .is_none()
    );
    assert!(
        provider
            .find_tightenable_choice(&[b1], &unsat_prefix, &empty, &empty_atoms)
            .is_none(),
        "pos=1 <= unsat_prefix_len=1 must be skipped"
    );
    assert!(
        provider
            .find_tightenable_choice(&[b2], &unsat_prefix, &empty, &empty_atoms)
            .is_some(),
        "pos=2 > unsat_prefix_len=1 must remain tightenable"
    );

    // (2) Direct `evaded_groups.clear()` exercise on `tighten_choice_groups`:
    //     Seed drifted solution at `(outer_b0, t_b1, c_b1)` where `c_b1` blocks
    //     `t_b0`, with `t_b1` ordered BEFORE `c_b1` and `c_b1` as a soft
    //     requirement so Pass 0 evades by flipping `outer_b0 -> outer_b1`
    //     (`!owner_kept` -> `t_gid` enters `evaded_groups`). Pass 1 then
    //     tightens `c_gid` (`c_b1 -> c_b0`), clearing `evaded_groups`, and
    //     Pass 2 retries `t_gid` and tightens to `t_b0` while keeping `outer_b0`!
    let (outer_name, outer_b0, t_gid, t_b0, t_b1, c_name, c_gid, c_b0, c_b1) = {
        let mut st = provider.state.borrow_mut();
        let (og, oname) = st.arena.alloc_any_of(
            None,
            vec![
                (
                    vec![BranchItem::Atom(Box::new(ga("app-misc/a")))],
                    "a".into(),
                ),
                (
                    vec![BranchItem::Atom(Box::new(ga("app-misc/b")))],
                    "b".into(),
                ),
            ],
        );
        let ob0 = st.arena.any_of_groups[og as usize].branches[0];
        let (tg, _) = st.arena.alloc_any_of(
            Some(ob0),
            vec![
                (
                    vec![BranchItem::Atom(Box::new(ga("dev-libs/t:2")))],
                    "t:2".into(),
                ),
                (
                    vec![BranchItem::Atom(Box::new(ga("dev-libs/t:1")))],
                    "t:1".into(),
                ),
            ],
        );
        if let SolvableEntry::AnyOfBranch { items, .. } = &mut st.arena.solvables[ob0.to_index()] {
            items.push(BranchItem::AnyOf(tg));
        }
        let tb0 = st.arena.any_of_groups[tg as usize].branches[0];
        let tb1 = st.arena.any_of_groups[tg as usize].branches[1];
        let (cg, cname) = st.arena.alloc_any_of(
            None,
            vec![
                (
                    vec![BranchItem::Atom(Box::new(ga("app-misc/c:2")))],
                    "c:2".into(),
                ),
                (
                    vec![BranchItem::Atom(Box::new(ga("app-misc/c:1")))],
                    "c:1".into(),
                ),
            ],
        );
        let cb0 = st.arena.any_of_groups[cg as usize].branches[0];
        let cb1 = st.arena.any_of_groups[cg as usize].branches[1];
        (oname, ob0, tg, tb0, tb1, cname, cg, cb0, cb1)
    };
    let (req_outer, req_c, pin_c1, pin_t1) = {
        let mut st = provider.state.borrow_mut();
        let ro = st
            .arena
            .intern_vs(VersionSetKey::AnyOfAll { name: outer_name });
        let rc = st.arena.intern_vs(VersionSetKey::AnyOfAll { name: c_name });
        let pc1 = st.arena.intern_vs(VersionSetKey::PinBranches {
            name: c_name,
            allowed: vec![c_b1],
        });
        let t_name = st.arena.any_of_groups[t_gid as usize].name;
        let pt1 = st.arena.intern_vs(VersionSetKey::PinBranches {
            name: t_name,
            allowed: vec![t_b1],
        });
        (
            ConditionalRequirement::from(Requirement::Single(ro)),
            ConditionalRequirement::from(Requirement::Single(rc)),
            pc1,
            pt1,
        )
    };
    let reqs = vec![req_outer, req_c];
    let mut solver = Solver::new(provider);
    let mut sol = solver
        .solve(
            Problem::new()
                .requirements(reqs.clone())
                .constraints(vec![pin_c1, pin_t1]),
        )
        .expect("initial drifted solution");
    if let (Some(ti), Some(ci)) = (
        sol.iter().position(|&s| s == t_b1),
        sol.iter().position(|&s| s == c_b1),
    ) && ti > ci
    {
        sol.swap(ti, ci);
    }
    assert_eq!(
        solver.provider().choice_group_chosen_pos(&sol, t_gid),
        Some(1)
    );
    assert_eq!(
        solver.provider().choice_group_chosen_pos(&sol, c_gid),
        Some(1)
    );

    let mut pinned = Vec::new();
    tighten_choice_groups(&mut solver, &reqs, &[c_b1, t_b1], &mut pinned, &mut sol);
    assert!(sol.contains(&outer_b0), "must keep outer_b0 (a)");
    assert!(
        sol.contains(&t_b0),
        "must tighten t_gid to t:2 after evaded_groups cleared"
    );
    assert!(sol.contains(&c_b0), "must tighten c_gid to c:2");
}
