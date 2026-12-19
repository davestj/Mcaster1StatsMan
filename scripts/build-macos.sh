#!/bin/bash
# Builds the signed and notarized macOS installers:
#   installer/Mcaster1StatsMan-<version>-macOS.pkg   app and the statsmand command
#   installer/Mcaster1StatsMan-<version>-macOS.dmg   drag the app to Applications
#
# Needs: Rust, tauri-cli, both Developer ID certificates in the keychain, and a
# notarytool keychain profile called "Mcaster1" (override with NOTARY_PROFILE).
#
#   scripts/build-macos.sh                 full build
#   scripts/build-macos.sh --no-notarize   signed only, nothing is sent to Apple
#   scripts/build-macos.sh --notarize-only send the installers already built
set -euo pipefail

cd "$(dirname "$0")/.."
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
# The same for every compiler involved, and no Homebrew libraries by accident.
export MACOSX_DEPLOYMENT_TARGET=12.0
unset LDFLAGS CPPFLAGS CFLAGS PKG_CONFIG_PATH

NAME=Mcaster1StatsMan
PROFILE="${NOTARY_PROFILE:-Mcaster1}"
VERSION=$(cat VERSION.txt)
# Package receipts only take numbers.
NUMBER=${VERSION%%-*}
OUT=installer
PKG="$OUT/$NAME-$VERSION-macOS.pkg"
DMG="$OUT/$NAME-$VERSION-macOS.dmg"

identity() {
    security find-identity -v | sed -n "s/.*\"\(Developer ID $1: .*\)\"/\1/p" | head -1
}
APP_ID=$(identity Application)
PKG_ID=$(identity Installer)
[[ -n "$APP_ID" && -n "$PKG_ID" ]] || { echo "Developer ID certificates not found"; exit 1; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

build() {
echo "== Building $NAME $VERSION"
cargo build --release --locked -p statsmand
(cd crates/statsman-app && cargo tauri build --bundles app -- --locked)

echo "== Signing the app"
APP="$WORK/root/Applications/$NAME.app"
mkdir -p "$WORK/root/Applications" "$WORK/root/usr/local/bin" "$OUT"
ditto "target/release/bundle/macos/$NAME.app" "$APP"
cp target/release/statsmand "$APP/Contents/MacOS/statsmand"
sign() { codesign --force --timestamp --options runtime --sign "$APP_ID" "$@"; }
sign --identifier com.mcaster1.statsmand "$APP/Contents/MacOS/statsmand"
sign "$APP"
codesign --verify --strict --deep "$APP"
ln -s "/Applications/$NAME.app/Contents/MacOS/statsmand" "$WORK/root/usr/local/bin/statsmand"

echo "== Building the PKG"
mkdir "$WORK/scripts"
cat > "$WORK/scripts/postinstall" <<'POST'
#!/bin/bash
# If the background service is in use, switch it to the new version.
user_id=$(stat -f %u /dev/console)
launchctl kickstart -k "gui/$user_id/com.mcaster1.statsmand" 2>/dev/null
exit 0
POST
chmod +x "$WORK/scripts/postinstall"
pkgbuild --analyze --root "$WORK/root" "$WORK/parts.plist" > /dev/null
# Always install to /Applications, even if a copy exists somewhere else.
plutil -replace 0.BundleIsRelocatable -bool false "$WORK/parts.plist"
pkgbuild --root "$WORK/root" --component-plist "$WORK/parts.plist" --scripts "$WORK/scripts" \
    --identifier com.mcaster1.statsman.pkg --version "$NUMBER" --install-location / \
    "$WORK/component.pkg" > /dev/null
cat > "$WORK/distribution.xml" <<XML
<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
    <title>$NAME $VERSION</title>
    <options customize="never" require-scripts="false" hostArchitectures="arm64"/>
    <volume-check><allowed-os-versions><os-version min="12.0"/></allowed-os-versions></volume-check>
    <choices-outline><line choice="default"/></choices-outline>
    <choice id="default" title="$NAME"><pkg-ref id="com.mcaster1.statsman.pkg"/></choice>
    <pkg-ref id="com.mcaster1.statsman.pkg" version="$NUMBER">component.pkg<must-close><app id="com.mcaster1.statsman"/></must-close></pkg-ref>
</installer-gui-script>
XML
rm -f "$PKG" "$DMG"
productbuild --distribution "$WORK/distribution.xml" --package-path "$WORK" \
    --sign "$PKG_ID" --timestamp "$PKG" > /dev/null

echo "== Building the DMG"
mkdir "$WORK/dmg"
ditto "$APP" "$WORK/dmg/$NAME.app"
ln -s /Applications "$WORK/dmg/Applications"
hdiutil create -quiet -volname "$NAME $VERSION" -srcfolder "$WORK/dmg" -format UDZO "$DMG"
codesign --force --timestamp --sign "$APP_ID" "$DMG"
}

[[ "${1:-}" == "--notarize-only" ]] || build

if [[ "${1:-}" == "--no-notarize" ]]; then
    echo "Signed, NOT notarized:"; ls -lh "$PKG" "$DMG"; exit 0
fi

echo "== Notarizing with Apple (usually a few minutes)"
notarize() {
    xcrun notarytool submit "$1" --keychain-profile "$PROFILE" --wait > "$2" 2>&1 || true
    if ! grep -q "status: Accepted" "$2"; then
        cat "$2"
        local id; id=$(sed -n 's/^ *id: //p' "$2" | head -1)
        [[ -z "$id" ]] || xcrun notarytool log "$id" --keychain-profile "$PROFILE"
        return 1
    fi
    xcrun stapler staple -q "$1"
}
notarize "$PKG" "$WORK/pkg.log" & pkg_job=$!
notarize "$DMG" "$WORK/dmg.log" & dmg_job=$!
failed=0
wait "$pkg_job" || failed=1
wait "$dmg_job" || failed=1
[[ $failed == 0 ]] || { echo "Notarization failed"; exit 1; }

echo "== Checking as another Mac would"
spctl --assess --type install --verbose "$PKG"
spctl --assess --type open --context context:primary-signature --verbose "$DMG"
ls -lh "$PKG" "$DMG"
