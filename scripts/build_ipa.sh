#!/bin/bash
set -euo pipefail

rm -rf build/
mkdir -p build

echo "Build Started!"
echo

CFLAGS_EXTRA=""
LDFLAGS_EXTRA=""
if [ -f "$PWD/third_party/lua/lib/liblua.a" ] && [ -f "$PWD/third_party/lua/src/lua.h" ]; then
  CFLAGS_EXTRA="$CFLAGS_EXTRA -I$PWD/third_party/lua/src -DHAS_LUA=1"
  LDFLAGS_EXTRA="$LDFLAGS_EXTRA -L$PWD/third_party/lua/lib -llua"
  echo "deps: lua enabled"
fi
if [ -f "$PWD/third_party/capstone/lib/libcapstone.a" ] && [ -f "$PWD/third_party/capstone/include/capstone/capstone.h" ]; then
  CFLAGS_EXTRA="$CFLAGS_EXTRA -I$PWD/third_party/capstone/include -DHAS_CAPSTONE=1"
  LDFLAGS_EXTRA="$LDFLAGS_EXTRA -L$PWD/third_party/capstone/lib -lcapstone"
  echo "deps: capstone enabled"
fi

xcodebuild \
  -project lara.xcodeproj \
  -scheme lara \
  -configuration Debug \
  -sdk iphoneos \
  -arch arm64e \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGN_IDENTITY="" \
  CODE_SIGN_ENTITLEMENTS="Config/lara.entitlements" \
  OTHER_CFLAGS="$CFLAGS_EXTRA" \
  OTHER_LDFLAGS="$LDFLAGS_EXTRA" \
  archive \
  -archivePath "$PWD/build/lara.xcarchive" 2>&1 | tee build/xcodebuild.log | xcpretty || { echo "=== build errors ==="; grep -n -E "error:" build/xcodebuild.log | head -60; exit 65; }

APP_PATH="$PWD/build/lara.xcarchive/Products/Applications/lara.app"
if [ ! -d "$APP_PATH" ]; then
  echo "Missing app at $APP_PATH"
  exit 1
fi
rm -rf "$PWD/build/Payload"
mkdir -p "$PWD/build/Payload"
cp -R "$APP_PATH" "$PWD/build/Payload/"

plutil -replace UIFileSharingEnabled -bool YES "$PWD/build/Payload/lara.app/Info.plist"

if command -v ldid >/dev/null 2>&1; then
  ldid -SConfig/lara.entitlements "$PWD/build/Payload/lara.app/lara"
else
  echo "ldid missing, fallback to codesign"
  codesign --force --sign - --entitlements Config/lara.entitlements "$PWD/build/Payload/lara.app/lara"
fi
(cd "$PWD/build" && /usr/bin/zip -qry lara.ipa Payload)

echo
echo "build successful!"
echo "ipa at: build/lara.ipa"
exit 0
