use std::io::Cursor;
use std::sync::atomic::{AtomicU64, Ordering};

use super::*;

fn mk_tmp(tag: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "mortis-tar-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn finalize_hdr(h: &mut [u8; TAR_BLOCK]) {
    h[148..156].fill(b' ');
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
}

fn mk_hdr(
    name: &str,
    typeflag: u8,
    uid: &[u8; 8],
    gid: &[u8; 8],
    uname: &str,
    gname: &str,
    size: usize,
) -> [u8; TAR_BLOCK] {
    let mut h = [0u8; TAR_BLOCK];
    h[..name.len()].copy_from_slice(name.as_bytes());
    h[100..108].copy_from_slice(b"0002755\0");
    h[108..116].copy_from_slice(uid);
    h[116..124].copy_from_slice(gid);
    h[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    h[136..148].copy_from_slice(b"00000000000\0");
    h[156] = typeflag;
    h[257..265].copy_from_slice(b"ustar\x0000");
    h[265..265 + uname.len()].copy_from_slice(uname.as_bytes());
    h[297..297 + gname.len()].copy_from_slice(gname.as_bytes());
    finalize_hdr(&mut h);
    h
}

fn mk_pax(typeflag: u8, records: &[(&str, &str)]) -> Vec<u8> {
    let mut body = Vec::new();
    for &(k, v) in records {
        let tail = format!("{k}={v}\n");
        let mut len = tail.len() + 2;
        while format!("{len} {tail}").len() != len {
            len = format!("{len} {tail}").len();
        }
        body.extend_from_slice(format!("{len} {tail}").as_bytes());
    }
    let mut out = mk_hdr(
        "Pax/0",
        typeflag,
        b"0000000\0",
        b"0000000\0",
        "",
        "",
        body.len(),
    )
    .to_vec();
    out.extend_from_slice(&body);
    out.resize(out.len().next_multiple_of(TAR_BLOCK), 0);
    out
}

#[test]
fn owner_table_resolves_names_and_falls_back_to_numeric_ids() {
    let table = OwnerTable::parse(
        "# comment\nroot:x:0:0:root:/root:/bin/bash\nportage:x:250:250::/var/tmp:/sbin/nologin\nportage:x:999:999:::\n",
        "root:x:0:\nshadow:x:978:\nwheel:x:10:root\n",
    );
    assert_eq!(table.resolve(0, 42, "root", "shadow"), (0, 978));
    assert_eq!(table.resolve(1, 2, "portage", "wheel"), (250, 10));
    assert_eq!(table.resolve(123, 456, "missing", "missing"), (123, 456));
    assert_eq!(table.resolve(0, 42, "", ""), (0, 42));
}

#[test]
fn tar_and_pax_parse_ustar_base256_uid_gid_mtime_and_pax_fields() {
    let mut stream = Vec::new();
    // 1. Classic ustar shadow/chage entry: 0:42 root:shadow
    stream.extend_from_slice(&mk_hdr(
        "usr/bin/chage",
        b'0',
        b"0000000\0",
        b"0000052\0",
        "root",
        "shadow",
        0,
    ));
    // 2. GNU base-256 uid/gid (> 2097151) AND GNU base-256 mtime (> 2^33, M-17)
    let mut big_uid = [0u8; 8];
    big_uid[0] = 0x80;
    big_uid[4..8].copy_from_slice(&10_000_000u32.to_be_bytes());
    let mut big_gid = [0u8; 8];
    big_gid[0] = 0x80;
    big_gid[4..8].copy_from_slice(&20_000_000u32.to_be_bytes());
    let mut h2 = mk_hdr("usr/bin/big", b'0', &big_uid, &big_gid, "", "", 0);
    let future_secs: u64 = 10_000_000_000; // year 2286 (> 11-octal-digit 2^33 - 1)
    let mut big_mtime = [0u8; 12];
    big_mtime[0] = 0x80;
    big_mtime[4..12].copy_from_slice(&future_secs.to_be_bytes());
    h2[136..148].copy_from_slice(&big_mtime);
    finalize_hdr(&mut h2);
    stream.extend_from_slice(&h2);

    // 3. Negative GNU base-256 mtime (0xff...) clamps cleanly to UNIX_EPOCH
    let mut h_neg = mk_hdr(
        "usr/bin/preepoch",
        b'0',
        b"0000000\0",
        b"0000000\0",
        "",
        "",
        0,
    );
    h_neg[136..148].fill(0xff);
    finalize_hdr(&mut h_neg);
    stream.extend_from_slice(&h_neg);

    // 4. Global PAX sets gname=wheel/gid=10; per-entry PAX overrides uid/uname
    stream.extend_from_slice(&mk_pax(b'g', &[("gid", "10"), ("gname", "wheel")]));
    stream.extend_from_slice(&mk_pax(b'x', &[("uid", "250"), ("uname", "portage")]));
    stream.extend_from_slice(&mk_hdr(
        "usr/bin/pax",
        b'0',
        b"0000000\0",
        b"0000000\0",
        "root",
        "root",
        0,
    ));
    stream.extend_from_slice(&[0u8; TAR_BLOCK * 2]);

    let mut cur = Cursor::new(stream);
    let mut gpax = PaxState::default();
    let mut budget =
        TarReadBudget::from_policy(ExtractPolicy::Full, ExtractPolicy::Full.default_limits());

    let e1 = next_tar_entry(&mut cur, &mut gpax, &mut budget)
        .unwrap()
        .unwrap();
    assert_eq!(
        (e1.uid, e1.gid, e1.uname.as_ref(), e1.gname.as_ref()),
        (0, 42, "root", "shadow")
    );

    let e2 = next_tar_entry(&mut cur, &mut gpax, &mut budget)
        .unwrap()
        .unwrap();
    assert_eq!(
        (e2.uid, e2.gid, e2.uname.as_ref(), e2.gname.as_ref()),
        (10_000_000, 20_000_000, "", "")
    );
    assert_eq!(e2.mtime, UNIX_EPOCH + Duration::from_secs(future_secs));

    let e_neg = next_tar_entry(&mut cur, &mut gpax, &mut budget)
        .unwrap()
        .unwrap();
    assert_eq!(e_neg.mtime, UNIX_EPOCH);

    let e3 = next_tar_entry(&mut cur, &mut gpax, &mut budget)
        .unwrap()
        .unwrap();
    assert_eq!(
        (e3.uid, e3.gid, e3.uname.as_ref(), e3.gname.as_ref()),
        (250, 10, "portage", "wheel")
    );

    assert!(
        next_tar_entry(&mut cur, &mut gpax, &mut budget)
            .unwrap()
            .is_none()
    );
}

#[test]
fn extract_tar_enforces_entry_count_total_bytes_and_ext_header_limits() {
    let tmp = mk_tmp("limits");

    // 1. Entry-count bomb rejected at limit + 1.
    let mut many = Vec::new();
    for i in 0..4 {
        many.extend_from_slice(&mk_hdr(
            &format!("f{i}"),
            b'0',
            b"0000000\0",
            b"0000000\0",
            "",
            "",
            0,
        ));
    }
    many.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
    let mut cur = Cursor::new(many);
    let err = extract_tar_with_limits(
        &mut cur,
        &tmp.join("d1"),
        None,
        &tmp,
        ExtractPolicy::Full,
        ExtractLimits {
            max_entries: 3,
            max_total_bytes: 1024 * 1024,
            max_xattr_bytes: 64 * 1024,
            max_owner_bytes: 64 * 1024,
        },
        false,
    )
    .unwrap_err();
    assert!(
        matches!(err, MergeError::Archive(ref m) if m.contains("entry limit")),
        "expected entry limit error, got {err:?}"
    );

    // 2. Total decompressed bytes bomb rejected BEFORE writing payload.
    let mut big = Vec::new();
    big.extend_from_slice(&mk_hdr(
        "bomb.bin",
        b'0',
        b"0000000\0",
        b"0000000\0",
        "",
        "",
        4096,
    ));
    big.extend_from_slice(&[0u8; 4096 + TAR_BLOCK * 2]);
    let mut cur2 = Cursor::new(big);
    let err2 = extract_tar_with_limits(
        &mut cur2,
        &tmp.join("d2"),
        None,
        &tmp,
        ExtractPolicy::Full,
        ExtractLimits {
            max_entries: 100,
            max_total_bytes: 2048,
            max_xattr_bytes: 64 * 1024,
            max_owner_bytes: 64 * 1024,
        },
        false,
    )
    .unwrap_err();
    assert!(
        matches!(err2, MergeError::Archive(ref m) if m.contains("size limit")),
        "expected size limit error, got {err2:?}"
    );
    assert!(!tmp.join("d2/bomb.bin").exists());

    // 3. Excessive consecutive PAX extended headers rejected cleanly.
    let mut spam = Vec::new();
    for _ in 0..=MAX_EXT_HEADERS_PER_ENTRY {
        spam.extend_from_slice(&mk_pax(b'g', &[("uname", "root")]));
    }
    spam.extend_from_slice(&mk_hdr("ok", b'0', b"0000000\0", b"0000000\0", "", "", 0));
    spam.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
    let mut cur3 = Cursor::new(spam);
    let err3 = extract_tar_with_limits(
        &mut cur3,
        &tmp.join("d3"),
        None,
        &tmp,
        ExtractPolicy::Full,
        ExtractPolicy::Full.default_limits(),
        false,
    )
    .unwrap_err();
    assert!(
        matches!(err3, MergeError::Archive(ref m) if m.contains("extended headers")),
        "expected ext header limit error, got {err3:?}"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn reapply_image_ownership_reresolves_changed_etc_group_and_keeps_sgid() {
    let tmp = mk_tmp("reown");
    let root = tmp.join("root");
    let img = tmp.join("img");
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::write(root.join("etc/passwd"), "root:x:0:0::/root:/bin/sh\n").unwrap();
    fs::write(root.join("etc/group"), "root:x:0:\n").unwrap();

    let fp_before = etc_accounts_fingerprint(&root);
    let mut stream = Vec::new();
    stream.extend_from_slice(&mk_hdr(
        "usr/bin/chage",
        b'0',
        b"0000000\0",
        b"0000052\0", // binhost gid 42
        "root",
        "shadow",
        0,
    ));
    stream.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
    let mut cur = Cursor::new(stream);
    let (_, owners) =
        extract_tar_impl(&mut cur, &img, None, &root, ExtractPolicy::Full, true).unwrap();
    assert_eq!(owners.len(), 1);
    assert_eq!((owners[0].resolved_uid, owners[0].resolved_gid), (0, 42));

    // Simulate `acct-group/shadow` landing before Phase 2 commit.
    fs::write(root.join("etc/group"), "root:x:0:\nshadow:x:978:\n").unwrap();
    let fp_after = etc_accounts_fingerprint(&root);
    assert_ne!(fp_before, fp_after);

    let updated = reapply_image_ownership(&root, &img, &owners).unwrap();
    assert_eq!(updated, vec![(PathBuf::from("usr/bin/chage"), 0, 978)]);
    assert_eq!(
        fs::symlink_metadata(img.join("usr/bin/chage"))
            .unwrap()
            .mode()
            & 0o7777,
        0o2755,
        "SGID bit must survive ownership re-resolution"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn m03_control_headers_pax_xattr_amplification_metadata_skip_and_hardlink_budget() {
    let tmp = mk_tmp("m03-budget");

    // 1. Control-header decompression bomb: 0-byte regular files padded with
    //    `b'x'` headers must count `512 + padded_raw_size` against `max_total_bytes`.
    let big_val = "A".repeat(1500);
    let mut ctrl_bomb = Vec::new();
    for i in 0..4 {
        ctrl_bomb.extend_from_slice(&mk_pax(b'x', &[("comment", &big_val)]));
        ctrl_bomb.extend_from_slice(&mk_hdr(
            &format!("f{i}"),
            b'0',
            b"0000000\0",
            b"0000000\0",
            "",
            "",
            0,
        ));
    }
    ctrl_bomb.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
    let err = extract_tar_with_limits(
        &mut Cursor::new(ctrl_bomb),
        &tmp.join("ctrl"),
        None,
        &tmp,
        ExtractPolicy::Full,
        ExtractLimits {
            max_entries: 100,
            max_total_bytes: 4096,
            max_xattr_bytes: 64 * 1024,
            max_owner_bytes: 64 * 1024,
        },
        false,
    )
    .unwrap_err();
    assert!(
        matches!(err, MergeError::Archive(ref m) if m.contains("size limit")),
        "expected control-header size limit error, got {err:?}"
    );

    // 2. PAX `b'g'` `SCHILY.xattr.*` amplification under Full policy hits xattr budget,
    //    while `MetadataOnly` skips storing `SCHILY.xattr.*` completely (0 xattr RAM).
    let xval = "X".repeat(512);
    let mut pax_amp = Vec::new();
    pax_amp.extend_from_slice(&mk_pax(b'g', &[("SCHILY.xattr.user.blob", &xval)]));
    for i in 0..6 {
        pax_amp.extend_from_slice(&mk_hdr(
            &format!("m{i}"),
            b'0',
            b"0000000\0",
            b"0000000\0",
            "",
            "",
            0,
        ));
    }
    pax_amp.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
    let err_amp = extract_tar_with_limits(
        &mut Cursor::new(&pax_amp),
        &tmp.join("amp-full"),
        None,
        &tmp,
        ExtractPolicy::Full,
        ExtractLimits {
            max_entries: 100,
            max_total_bytes: 1024 * 1024,
            max_xattr_bytes: 1024,
            max_owner_bytes: 64 * 1024,
        },
        false,
    )
    .unwrap_err();
    assert!(
        matches!(err_amp, MergeError::Archive(ref m) if m.contains("xattr memory limit")),
        "expected xattr budget error on global PAX amplification, got {err_amp:?}"
    );
    let (meta_xattrs, _) = extract_tar_with_limits(
        &mut Cursor::new(&pax_amp),
        &tmp.join("amp-meta"),
        None,
        &tmp,
        ExtractPolicy::MetadataOnly,
        ExtractPolicy::MetadataOnly.default_limits(),
        false,
    )
    .unwrap();
    assert!(
        meta_xattrs.is_empty(),
        "MetadataOnly must skip storing SCHILY.xattr.* entirely"
    );

    // 3. Post-loop hardlink-group xattr cloning must enforce `max_xattr_bytes`.
    let mut hl_bomb = Vec::new();
    hl_bomb.extend_from_slice(&mk_pax(b'x', &[("SCHILY.xattr.user.cap", &xval)]));
    hl_bomb.extend_from_slice(&mk_hdr(
        "primary",
        b'0',
        b"0000000\0",
        b"0000000\0",
        "",
        "",
        0,
    ));
    for i in 0..4 {
        let mut h = mk_hdr(
            &format!("alias{i}"),
            b'1',
            b"0000000\0",
            b"0000000\0",
            "",
            "",
            0,
        );
        h[157..157 + "primary".len()].copy_from_slice(b"primary");
        finalize_hdr(&mut h);
        hl_bomb.extend_from_slice(&h);
    }
    hl_bomb.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
    let err_hl = extract_tar_with_limits(
        &mut Cursor::new(hl_bomb),
        &tmp.join("hl-bomb"),
        None,
        &tmp,
        ExtractPolicy::Full,
        ExtractLimits {
            max_entries: 100,
            max_total_bytes: 1024 * 1024,
            max_xattr_bytes: 1024,
            max_owner_bytes: 64 * 1024,
        },
        false,
    )
    .unwrap_err();
    assert!(
        matches!(err_hl, MergeError::Archive(ref m) if m.contains("xattr memory limit")),
        "expected xattr budget error on hardlink cloning, got {err_hl:?}"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn m12_hardlink_sibling_inherits_primary_owner_when_primary_is_masked_before_reapply() {
    let tmp = mk_tmp("m12-hl-owner");
    let root = tmp.join("root");
    let img = tmp.join("img");
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::write(root.join("etc/passwd"), "root:x:0:0::/root:/bin/sh\n").unwrap();
    fs::write(root.join("etc/group"), "root:x:0:\n").unwrap();

    let mut stream = Vec::new();
    stream.extend_from_slice(&mk_hdr(
        "usr/bin/primary",
        b'0',
        b"0000000\0",
        b"0000052\0", // binhost gid 42
        "root",
        "shadow",
        0,
    ));
    // Hardlink sibling has zeroed uid/gid/uname/gname in its tar header.
    let mut alias = mk_hdr("usr/bin/alias", b'1', b"0000000\0", b"0000000\0", "", "", 0);
    alias[157..157 + "usr/bin/primary".len()].copy_from_slice(b"usr/bin/primary");
    finalize_hdr(&mut alias);
    stream.extend_from_slice(&alias);
    stream.extend_from_slice(&[0u8; TAR_BLOCK * 2]);

    let (_, owners) = extract_tar_impl(
        &mut Cursor::new(stream),
        &img,
        None,
        &root,
        ExtractPolicy::Full,
        true,
    )
    .unwrap();
    assert_eq!(owners.len(), 2);

    // Simulate Phase 1 `INSTALL_MASK` deleting primary, then `acct-group/shadow` landing.
    fs::remove_file(img.join("usr/bin/primary")).unwrap();
    fs::write(root.join("etc/group"), "root:x:0:\nshadow:x:978:\n").unwrap();

    let updated = reapply_image_ownership(&root, &img, &owners).unwrap();
    assert_eq!(updated, vec![(PathBuf::from("usr/bin/alias"), 0, 978)]);
    assert_eq!(
        fs::symlink_metadata(img.join("usr/bin/alias"))
            .unwrap()
            .mode()
            & 0o7777,
        0o2755,
        "SGID bit must survive re-resolution on surviving hardlink sibling"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn owner_budget_arc_sharing_linkpath_skip_and_trailing_zero_budget() {
    let tmp = mk_tmp("owner-budget");

    // 1. `next_tar_entry` skips `global_pax.linkpath` on `b'0'` regular files.
    let mut link_skip = Vec::new();
    link_skip.extend_from_slice(&mk_pax(b'g', &[("linkpath", "ignored-on-reg")]));
    link_skip.extend_from_slice(&mk_hdr("p", b'0', b"0000000\0", b"0000000\0", "", "", 0));
    link_skip.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
    let mut gpax = PaxState::default();
    let mut b =
        TarReadBudget::from_policy(ExtractPolicy::Full, ExtractPolicy::Full.default_limits());
    let first = next_tar_entry(&mut Cursor::new(&link_skip), &mut gpax, &mut b)
        .unwrap()
        .unwrap();
    assert!(first.linkpath.is_empty());

    // 2. `b'g'` uname shares a single `Arc<str>` allocation across entries & hardlinks,
    //    `collect_owners = false` returns empty owners, and `max_owner_bytes` caps
    //    both primary entries and hardlink siblings when `collect_owners = true`.
    let mut stream = Vec::new();
    stream.extend_from_slice(&mk_pax(b'g', &[("uname", "portage"), ("gname", "portage")]));
    stream.extend_from_slice(&mk_hdr("p", b'0', b"0000000\0", b"0000000\0", "", "", 0));
    for i in 0..4 {
        let mut h = mk_hdr(
            &format!("h{i}"),
            b'1',
            b"0000000\0",
            b"0000000\0",
            "",
            "",
            0,
        );
        h[157] = b'p';
        finalize_hdr(&mut h);
        stream.extend_from_slice(&h);
    }
    stream.extend_from_slice(&[0u8; TAR_BLOCK * 2]);

    // `collect_owners = false` collects zero owner entries even with `b'g'` uname.
    let (_, no_owners) = extract_tar_impl(
        &mut Cursor::new(&stream),
        &tmp.join("no-owners"),
        None,
        &tmp,
        ExtractPolicy::Full,
        false,
    )
    .unwrap();
    assert!(no_owners.is_empty());

    // `collect_owners = true` shares `Arc<str>` across primary & hardlink siblings.
    let (_, owners) = extract_tar_impl(
        &mut Cursor::new(&stream),
        &tmp.join("arc-owners"),
        None,
        &tmp,
        ExtractPolicy::Full,
        true,
    )
    .unwrap();
    assert_eq!(owners.len(), 5);
    assert!(
        owners
            .iter()
            .all(|o| Arc::ptr_eq(&o.uname, &owners[0].uname))
    );
    assert!(
        owners
            .iter()
            .all(|o| Arc::ptr_eq(&o.gname, &owners[0].gname))
    );

    // Tight `max_owner_bytes` rejects hardlink owner amplification cleanly.
    let err = extract_tar_with_limits(
        &mut Cursor::new(&stream),
        &tmp.join("tight-owners"),
        None,
        &tmp,
        ExtractPolicy::Full,
        ExtractLimits {
            max_entries: 100,
            max_total_bytes: 1024 * 1024,
            max_xattr_bytes: 64 * 1024,
            max_owner_bytes: 120,
        },
        true,
    )
    .unwrap_err();
    assert!(
        matches!(err, MergeError::Archive(ref m) if m.contains("owner metadata memory limit")),
        "expected owner memory limit error, got {err:?}"
    );

    // 2. Trailing zero-block bomb after first EOF zero block is bounded by `max_total_bytes`.
    let mut trail_bomb = Vec::new();
    trail_bomb.extend_from_slice(&mk_hdr("ok", b'0', b"0000000\0", b"0000000\0", "", "", 0));
    trail_bomb.extend_from_slice(&[0u8; TAR_BLOCK * 10]);
    let err_trail = extract_tar_with_limits(
        &mut Cursor::new(&trail_bomb),
        &tmp.join("trail-bomb"),
        None,
        &tmp,
        ExtractPolicy::Full,
        ExtractLimits {
            max_entries: 100,
            max_total_bytes: 2048,
            max_xattr_bytes: 64 * 1024,
            max_owner_bytes: 64 * 1024,
        },
        false,
    )
    .unwrap_err();
    assert!(
        matches!(err_trail, MergeError::Archive(ref m) if m.contains("size limit")),
        "expected trailing zero bomb size limit error, got {err_trail:?}"
    );

    let _ = fs::remove_dir_all(&tmp);
}
