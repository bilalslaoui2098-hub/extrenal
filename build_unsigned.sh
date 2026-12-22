#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$ROOT/build"
ARCHIVE="$BUILD_DIR/VESPER-Build-49.xcarchive"
IPA="$BUILD_DIR/VESPER-Build-49-unsigned.ipa"
echo "Building repository revision: $(git -C "$ROOT" rev-parse --short HEAD)"

rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR"
command -v xcodebuild >/dev/null || { echo 'xcodebuild is required on macOS' >&2; exit 127; }
python3 "$ROOT/generate_embedded_localizations.py"

xcodebuild \
  -project "$ROOT/ThreeOneOSFive.xcodeproj" \
  -scheme 3105 \
  -configuration Release \
  -sdk iphoneos \
  -archivePath "$ARCHIVE" \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGN_IDENTITY='' \
  archive

APP="$ARCHIVE/Products/Applications/VESPER.app"
test -d "$APP"
python3 - "$APP/Info.plist" <<'PYTOKEN'
import os, plistlib, sys
from pathlib import Path
value = os.environ.get("M3SB_PACKAGE_TOKEN", "")
if not value:
    raise SystemExit("M3SB_PACKAGE_TOKEN is required to build an activatable IPA.")
path = Path(sys.argv[1])
with path.open("rb") as stream:
    info = plistlib.load(stream)
info["M3SBPackageToken"] = value
with path.open("wb") as stream:
    plistlib.dump(info, stream, sort_keys=False)
PYTOKEN

# Remote patches must never be embedded in the signed app. Remove packages
# from every possible Xcode resource layout, not only from the app root.
find "$APP" -type f -name '*.3105' -print -delete
if find "$APP" -type f -name '*.3105' -print -quit | grep -q .; then
  echo "Error: a local .3105 patch remains inside the app bundle." >&2
  exit 1
fi
echo "Verified no bundled local patch resources; patches are loaded only from VesperDash online."

/usr/libexec/PlistBuddy -c "Set :CFBundleExecutable VESPER" "$APP/Info.plist" || true
/usr/libexec/PlistBuddy -c "Set :CFBundlePackageType APPL" "$APP/Info.plist" || true

test -f "$APP/VESPER"
# Keep the requested 400 MiB filler before the resource footer is appended.
# The footer must remain at EOF so embed_app_resources.py can verify it.
printf 'Adding 400 MiB executable padding...\n'
dd if=/dev/zero bs=1m count=400 2>/dev/null >> "$APP/VESPER"
python3 "$ROOT/embed_app_resources.py" "$APP"
python3 "$ROOT/embed_app_resources.py" --strip-audio "$APP"
mkdir -p "$BUILD_DIR/Payload"
cp -R "$APP" "$BUILD_DIR/Payload/"
(
  cd "$BUILD_DIR"
  /usr/bin/zip -9qry "$IPA" Payload
  rm -rf Payload
)
ls -lh "$IPA"
echo "$IPA"
