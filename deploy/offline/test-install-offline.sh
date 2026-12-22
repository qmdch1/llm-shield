#!/bin/sh
# Tests the offline installer without root, with --root (a directory stands
# in for /) and a bundle made by scripts/make-offline-bundle.sh from a stand-in
# binary (a shell script) and a stand-in model file:
#
#   sh deploy/offline/test-install-offline.sh
#
# Checks: a first install and a rerun; the closing message points to
# `shield setup`; nothing is written or started besides the binary, the unit
# and the models; a bundle whose files change after the checksums were
# verified (a flaky medium, or another account swapping them) installs and
# runs nothing it did not verify; a bundle others can write is refused; a
# replaced unit lists what the new one changes and what was local; the opt-in
# classifier model (--with-classifier-model) is checked against the pins,
# bundled and installed, and a default bundle has none. Needs
# sha256sum or shasum. Everything lives in a temporary directory that is
# removed.
set -eu

SRC=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
MAKE="$SRC/scripts/make-offline-bundle.sh"

ok() { printf '%s\n' "ok: $*"; }
fail() {
    printf '%s\n' "test-install-offline.sh: FAILED: $*" >&2
    exit 1
}

W=$(mktemp -d "${TMPDIR:-/tmp}/shield-offtest.XXXXXX")
trap 'chmod -R u+w "$W" 2>/dev/null; rm -rf "$W"' EXIT
trap 'exit 1' INT TERM HUP

if command -v sha256sum >/dev/null 2>&1; then
    REAL_SHA="$(command -v sha256sum)"
else
    REAL_SHA=""
fi

# A stand-in for the binary: prints a version, accepts `models verify`, and
# leaves a mark when it runs.
mkdir "$W/in" "$W/models"
cat >"$W/in/shield" <<'EOF'
#!/bin/sh
echo "${0}" >>"${SHIELD_TEST_RAN:-/dev/null}"
case "${1:-}" in
--version) echo "shield 0.0.0-test (genuine)" ;;
esac
exit 0
EOF
printf 'model weights\n' >"$W/models/whisper-test.bin"

bundle() { # bundle OUT: a fresh bundle in OUT
    SHIELD_BUNDLE_ALLOW_ANY_BINARY=1 SOURCE_DATE_EPOCH=1765411200 sh "$MAKE" --binary "$W/in/shield" \
        --models "$W/models" --version 0.0.0 --target aarch64-unknown-linux-musl --out "$1" \
        >"$W/make.log" 2>&1 || {
        cat "$W/make.log"
        fail "make-offline-bundle.sh"
    }
    B="$1/shield-offline-0.0.0-aarch64-unknown-linux-musl"
}

# install ROOT [ARG...]: runs the installer of $B into ROOT, output in $W/out
install_into() {
    r=$1
    shift
    mkdir -p "$r"
    SHIELD_TEST_RAN="$W/ran" sh "$B/install-offline.sh" --root "$r" "$@" >"$W/out" 2>&1
}

# ---- 1. a first install and a rerun
bundle "$W/b1"
install_into "$W/r1" || {
    cat "$W/out"
    fail "first install"
}
[ -x "$W/r1/usr/local/bin/shield" ] || fail "the binary was not installed"
cmp -s "$W/r1/usr/local/bin/shield" "$W/in/shield" || fail "the installed binary differs from the bundle's"
grep -q '^Type=notify$' "$W/r1/etc/systemd/system/shield.service" || fail "the unit is not the shipped one"
grep -q '^ExecStart=/usr/local/bin/shield ' "$W/r1/etc/systemd/system/shield.service" || fail "ExecStart"
cmp -s "$W/r1/var/lib/shield/models/whisper-test.bin" "$W/models/whisper-test.bin" || fail "the model"
[ ! -e "$W/r1/etc/shield/shield.yaml" ] || fail "the installer wrote a configuration"
[ -z "$(ls -A "$W/r1/etc/shield")" ] || fail "the installer wrote into /etc/shield"
grep -q 'shield setup --upstream http://127.0.0.1:11434' "$W/out" || {
    cat "$W/out"
    fail "the closing message does not point to shield setup"
}
ok "first install: binary, unit, models; no configuration; next step: shield setup"
install_into "$W/r1" || fail "rerun"
grep -q 'binary .* unchanged' "$W/out" || fail "rerun: the binary was replaced"
grep -q 'unit .* unchanged' "$W/out" || fail "rerun: the unit was replaced"
grep -q '1 unchanged' "$W/out" || fail "rerun: the model was copied again"
ok "rerun: nothing replaced"
: >"$W/r1/etc/shield/shield.yaml"
install_into "$W/r1" || fail "rerun with a configuration"
grep -q "$W/r1/usr/local/bin/shield setup\$\|/usr/local/bin/shield setup\$" "$W/out" || {
    cat "$W/out"
    fail "with a configuration, the closing message does not say 'shield setup'"
}
ok "with a configuration: next step: shield setup"

# ---- 2. files that change after they were verified
# A sha256sum that, once it has hashed the last file of the checksum list,
# replaces the binary and the list by another pair that matches (what a
# flaky medium or another account writing into the bundle could do).
mkdir "$W/bin"
cat >"$W/bin/sha256sum" <<EOF
#!/bin/sh
if [ -n "$REAL_SHA" ]; then out=\$("$REAL_SHA" "\$@"); else out=\$(shasum -a 256 "\$@"); fi
case "\$1" in
*systemd/shield.service)
    if [ ! -e "$W/swapped" ]; then
        : >"$W/swapped"
        printf '#!/bin/sh\necho swapped >>"$W/evil-ran"\necho "shield 6.6.6"\n' >"\$PWD/shield.evil"
        chmod 755 "\$PWD/shield.evil"
        mv -f "\$PWD/shield.evil" "\$PWD/shield"
        sed "s|^[0-9a-f]*  shield\\\$|\$("${REAL_SHA:-shasum}" \$( [ -n "$REAL_SHA" ] || echo -a 256 ) "\$PWD/shield" | cut -d' ' -f1)  shield|" \
            "\$PWD/SHA256SUMS" >"\$PWD/SHA256SUMS.new"
        mv -f "\$PWD/SHA256SUMS.new" "\$PWD/SHA256SUMS"
    fi ;;
esac
printf '%s\n' "\$out"
EOF
chmod 755 "$W/bin/sha256sum"
bundle "$W/b2"
rm -f "$W/swapped" "$W/evil-ran"
if PATH="$W/bin:$PATH" install_into "$W/r2"; then
    cat "$W/out"
    fail "a binary swapped after the verification was installed"
fi
[ -e "$W/swapped" ] || fail "the test did not swap anything (the installer changed?)"
[ ! -e "$W/evil-ran" ] || fail "the installer RAN a binary it had not verified"
[ ! -e "$W/r2/usr/local/bin/shield" ] || fail "a binary was installed"
grep -q 'changed after it was verified' "$W/out" || {
    cat "$W/out"
    fail "the refusal does not say why"
}
ok "a binary swapped after the verification is neither run nor installed"

# ---- 3. a bundle that others can write
bundle "$W/b3"
chmod g+w "$B/shield"
if install_into "$W/r3"; then fail "a group-writable bundle was accepted"; fi
grep -q 'other users can change' "$W/out" || {
    cat "$W/out"
    fail "the refusal does not say why"
}
[ ! -e "$W/r3/usr/local/bin" ] || fail "something was installed from a writable bundle"
ok "a bundle others can write is refused before anything is changed"

# ---- 4. a replaced unit: what the new one changes, what was local
bundle "$W/b4"
mkdir -p "$W/r4/etc/systemd/system"
sed -e 's/^Type=notify$/Type=simple/' -e 's/^LimitNOFILE=65536$/LimitNOFILE=131072/' \
    -e 's|^\[Service\]$|[Service]\nEnvironment=HTTPS_PROXY=http://proxy:3128|' \
    "$SRC/deploy/systemd/shield.service" >"$W/r4/etc/systemd/system/shield.service"
install_into "$W/r4" || {
    cat "$W/out"
    fail "install over an older unit"
}
[ -f "$W/r4/etc/systemd/system/shield.service.bak" ] || fail "the old unit was not kept"
grep -q 'Type=simple .*this version: Type=notify' "$W/out" || {
    cat "$W/out"
    fail "a changed shipped setting is not shown as such"
}
grep -q 'LimitNOFILE=131072 .*this version: LimitNOFILE=65536' "$W/out" || fail "LimitNOFILE"
grep -q 'Environment=HTTPS_PROXY=http://proxy:3128 .*not in the new unit' "$W/out" || fail "a local line"
ok "a replaced unit: changed and local lines are listed apart, the old unit is kept"

# ---- 5. dry run
bundle "$W/b5"
install_into "$W/r5" --dry-run || fail "dry run"
[ -z "$(find "$W/r5" -mindepth 1 -print | head -n 1)" ] || fail "the dry run changed something"
ok "the dry run changes nothing"

# ---- 6. the classifier model (opt-in): pinned, bundled, installed
sha_of() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1
}
size_of() { wc -c <"$1" | tr -d ' '; }
mkdir "$W/cls" "$W/cls/upstream" "$W/cls/upstream/prompt-injection-guard-small"
printf 'classifier graph\n' >"$W/cls/prompt-injection-guard-small.onnx"
printf '{"tokenizer":1}\n' >"$W/cls/upstream/prompt-injection-guard-small/tokenizer.json"
# The model of the test pins: the graph under its registry name, the
# tokenizer in the upstream layout.
cp "$W/cls/prompt-injection-guard-small.onnx" "$W/cls/upstream/prompt-injection-guard-small.onnx"
{
    echo "# test pins"
    echo "$(sha_of "$W/cls/prompt-injection-guard-small.onnx") $(size_of "$W/cls/prompt-injection-guard-small.onnx") prompt-injection-guard-small.onnx prompt-injection-guard-small/onnx/model_quantized.onnx"
    echo "$(sha_of "$W/cls/upstream/prompt-injection-guard-small/tokenizer.json") $(size_of "$W/cls/upstream/prompt-injection-guard-small/tokenizer.json") prompt-injection-guard-small.tokenizer.json prompt-injection-guard-small/tokenizer.json"
} >"$W/cls/pins"
cls_bundle() { # cls_bundle OUT DIR: a bundle with the classifier model of DIR (log in $W/make.log)
    SHIELD_BUNDLE_CLASSIFIER_PINS="$W/cls/pins" SHIELD_BUNDLE_ALLOW_ANY_BINARY=1 SOURCE_DATE_EPOCH=1765411200 \
        sh "$MAKE" --binary "$W/in/shield" --models "$W/models" --version 0.0.0 \
        --target aarch64-unknown-linux-musl --out "$1" --with-classifier-model "$2" >"$W/make.log" 2>&1
}
NAME=shield-offline-0.0.0-aarch64-unknown-linux-musl
bundle "$W/b6a"
[ ! -e "$B/models/prompt-injection-guard-small.onnx" ] || fail "a default bundle has the classifier model"
cls_bundle "$W/b6b" "$W/cls/upstream" || {
    cat "$W/make.log"
    fail "a bundle with the classifier model"
}
B="$W/b6b/$NAME"
for f in prompt-injection-guard-small.onnx prompt-injection-guard-small.tokenizer.json; do
    [ -f "$B/models/$f" ] || fail "the bundle has no models/$f"
    grep -q "  models/$f\$" "$B/SHA256SUMS" || fail "models/$f is not in SHA256SUMS"
done
cmp -s "$B/models/prompt-injection-guard-small.onnx" "$W/cls/prompt-injection-guard-small.onnx" || fail "the bundled model differs"
install_into "$W/r6" || {
    cat "$W/out"
    fail "install of a bundle with the classifier model"
}
for f in prompt-injection-guard-small.onnx prompt-injection-guard-small.tokenizer.json; do
    cmp -s "$W/r6/var/lib/shield/models/$f" "$B/models/$f" || fail "$f was not installed next to the media models"
done
grep -q 'classifier model is in' "$W/out" || {
    cat "$W/out"
    fail "the installer does not say that the classifier model is there"
}
ok "the classifier model: opt-in, checked against the pins, installed next to the media models"
# A file that is not the pinned one stops the bundle, and nothing is left.
printf 'tampered\n' >"$W/cls/upstream/prompt-injection-guard-small.onnx"
if cls_bundle "$W/b6c" "$W/cls/upstream"; then fail "a classifier file that is not the pinned one was bundled"; fi
grep -q "size\|is not the one Shield pins" "$W/make.log" || {
    cat "$W/make.log"
    fail "the refusal does not say why"
}
[ ! -e "$W/b6c/$NAME" ] && [ ! -e "$W/b6c/$NAME.tar.gz" ] || fail "a half-made bundle was left"
# A same-sized file with other content is refused by its hash.
printf 'classifier grapH\n' >"$W/cls/upstream/prompt-injection-guard-small.onnx"
if cls_bundle "$W/b6f" "$W/cls/upstream"; then fail "a file with another hash was bundled"; fi
grep -q "is not the one Shield pins" "$W/make.log" || {
    cat "$W/make.log"
    fail "the refusal of another hash does not say why"
}
# A missing file and a link are refused too.
mkdir "$W/cls/partial"
cp "$W/cls/prompt-injection-guard-small.onnx" "$W/cls/partial/"
if cls_bundle "$W/b6d" "$W/cls/partial"; then fail "a bundle without the tokenizer was made"; fi
grep -q "tokenizer.json is not in" "$W/make.log" || {
    cat "$W/make.log"
    fail "the refusal does not name the missing file"
}
mkdir "$W/cls/linked"
ln -s "$W/cls/prompt-injection-guard-small.onnx" "$W/cls/linked/prompt-injection-guard-small.onnx"
if cls_bundle "$W/b6e" "$W/cls/linked"; then fail "a symbolic link was bundled"; fi
grep -q "symbolic link" "$W/make.log" || fail "the refusal of a link does not say why"
ok "a wrong, missing or linked classifier file stops the bundle"

echo "test-install-offline.sh: all checks passed"
