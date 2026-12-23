#!/bin/sh
# Regenerates the OpenPGP and gpkg test fixtures with throwaway keys.
# Requires gpg (>= 2.1), python3 with Portage >= 3.0.83, xz. Secret keys
# live only in a temporary GNUPGHOME that is deleted on exit; only public
# keys and signed artifacts are written.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
gpkg_dir="$here/../gpkg"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
g() { gpg --yes --batch --no-tty --pinentry-mode loopback --passphrase '' "$@"; }
fpr() { gpg --batch --with-colons --list-keys "$1" | awk -F: '/^fpr/ {print $10; exit}'; }

# signer: certify-only primary + signing subkey (exercises subkey bindings).
g --quick-gen-key 'Mortis Signer <signer@mortis.invalid>' ed25519 cert never
signer=$(fpr signer@mortis.invalid)
g --quick-add-key "$signer" ed25519 sign never
# other: primary key signs directly (exercises primary-key signatures).
g --quick-gen-key 'Mortis Other <other@mortis.invalid>' ed25519 sign never
other=$(fpr other@mortis.invalid)
# expired: valid in 2020 only.
g --faked-system-time 20200101T000000 \
  --quick-gen-key 'Mortis Expired <expired@mortis.invalid>' ed25519 sign 1y
expired=$(fpr expired@mortis.invalid)
# revoked: signs, then gets revoked.
g --quick-gen-key 'Mortis Revoked <revoked@mortis.invalid>' ed25519 sign never
revoked=$(fpr revoked@mortis.invalid)

cd "$here"
printf 'mortis test payload\n' > data.txt
g --local-user "$signer" --detach-sign --output data.txt.sig data.txt
g --local-user "$signer" --armor --detach-sign --output data.txt.asc data.txt
g --local-user "$other" --detach-sign --output data.txt.other.sig data.txt
g --faked-system-time 20200601T000000 --local-user "$expired" \
  --detach-sign --output data.txt.expired.sig data.txt
g --local-user "$revoked" --detach-sign --output data.txt.revoked.sig data.txt
printf 'DATA a 1\n- dashed line\nFrom here\n' |
  g --local-user "$signer" --clear-sign --output cleartext.asc
sed 's/^:-----/-----/' "$GNUPGHOME/openpgp-revocs.d/$revoked.rev" | g --import
for k in signer other expired revoked; do
  eval "id=\$$k"
  gpg --batch --export "$id" > "$k.pub.gpg"
done

# Extract signer's raw OpenPGP keyblock directly from pubring.kbx (contains
# GnuPG Tag::Trust packets interleaved with key/UID/sig/subkey packets).
python3 - "$GNUPGHOME/pubring.kbx" "$signer" "$here/signer.kbx.keyblock" <<'EOF'
import struct, sys

kbx_path, want_fpr, out_path = sys.argv[1:]
kbx = open(kbx_path, "rb").read()
pos = 0
while pos + 5 <= len(kbx):
    blen = struct.unpack(">I", kbx[pos:pos + 4])[0]
    btype = kbx[pos + 4]
    blob = kbx[pos:pos + blen]
    if btype == 2:
        koff, klen = struct.unpack(">II", blob[8:16])
        nkeys, kinfo_size = struct.unpack(">HH", blob[16:20])
        fprs = [blob[20 + i * kinfo_size:20 + i * kinfo_size + 20].hex().upper() for i in range(nkeys)]
        if want_fpr.upper() in fprs:
            open(out_path, "wb").write(blob[koff:koff + klen])
            break
    pos += blen
else:
    raise SystemExit(f"signer {want_fpr} not found in pubring.kbx")
EOF

# A real Portage-built gpkg signed by `signer` (armored detached member
# signatures + clearsigned Manifest, exactly like FEATURES=binpkg-signing).
mkdir -p "$work/root/usr/share/mortis" "$gpkg_dir"
printf 'hello from mortis\n' > "$work/root/usr/share/mortis/hello"
python3 - "$GNUPGHOME" "$signer" "$work/root" "$gpkg_dir/signed.gpkg.tar" <<'EOF'
import sys
import portage
from portage.gpkg import gpkg

home, key, root, out = sys.argv[1:]
settings = portage.config(clone=portage.settings)
settings.unlock()
settings["BINPKG_COMPRESS"] = "xz"
settings["BINPKG_GPG_SIGNING_GPG_HOME"] = home
settings["BINPKG_GPG_SIGNING_KEY"] = key
settings["BINPKG_GPG_SIGNING_DIGEST"] = "SHA512"
settings["BINPKG_GPG_SIGNING_BASE_COMMAND"] = (
    "/usr/bin/gpg --sign --armor --pinentry-mode loopback --passphrase= [PORTAGE_CONFIG]"
)
settings["BINPKG_GPG_VERIFY_GPG_HOME"] = home
settings.features.add("binpkg-signing")
metadata = {"CATEGORY": b"app-misc\n", "PF": b"mortis-test-1.0\n", "SLOT": b"0\n"}
gpkg(settings, "mortis-test-1.0-1", out).compress(root, metadata)
# Sanity: Portage itself must accept the package.
gpkg(settings, "mortis-test-1.0-1", out, verify_signature=True)._verify_binpkg()
EOF
