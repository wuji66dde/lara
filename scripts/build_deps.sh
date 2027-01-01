#!/bin/bash
# 构建 iOS 依赖静态库（Lua 5.4 / Capstone），产出到 third_party/
# 使用：./scripts/build_deps.sh [lua] [capstone]
set -uo pipefail

ROOT="$PWD"
TP="$ROOT/third_party"
SDK=$(xcrun --sdk iphoneos --show-sdk-path)
ARCH="${ARCH:-arm64e}"
MINVER="16.0"
WANT="${*:-lua capstone}"

mkdir -p "$TP"

build_lua() {
  if [ -f "$TP/lua/lib/liblua.a" ] && [ -f "$TP/lua/src/lua.h" ]; then echo "lua: cached"; return 0; fi
  echo "=== building lua 5.4.7"
  rm -rf /tmp/lua-5.4.7 /tmp/luaobj; mkdir -p /tmp/luaobj "$TP/lua/lib" "$TP/lua/src"
  if ! curl -fsSL "https://www.lua.org/ftp/lua-5.4.7.tar.gz" -o /tmp/lua.tgz; then echo "lua: download failed"; return 0; fi
  tar xzf /tmp/lua.tgz -C /tmp || { echo "lua: untar failed"; return 0; }
  local obj=""
  for f in /tmp/lua-5.4.7/src/*.c; do
    b=$(basename "$f")
    case "$b" in lua.c|luac.c|onelua.c) continue;; esac
    if xcrun --sdk iphoneos clang -arch "$ARCH" -miphoneos-version-min="$MINVER" -isysroot "$SDK" \
        -O2 -DNDEBUG -DLUA_USE_IOS -c "$f" -o "/tmp/luaobj/$b.o" 2>/tmp/lua_err_$b.log; then
      obj="$obj /tmp/luaobj/$b.o"
    else
      echo "lua: compile failed $b"; tail -3 /tmp/lua_err_$b.log
      # LUA_USE_IOS 可能不存在于该版本，退回默认配置
      if xcrun --sdk iphoneos clang -arch "$ARCH" -miphoneos-version-min="$MINVER" -isysroot "$SDK" \
          -O2 -DNDEBUG -c "$f" -o "/tmp/luaobj/$b.o" 2>/dev/null; then
        obj="$obj /tmp/luaobj/$b.o"
      fi
    fi
  done
  xcrun --sdk iphoneos ar rcs "$TP/lua/lib/liblua.a" $obj || { echo "lua: ar failed"; return 0; }
  cp /tmp/lua-5.4.7/src/*.h "$TP/lua/src/" || true
  echo "lua: ok $(ls -l "$TP/lua/lib/liblua.a" | awk '{print $5}')"
}

build_capstone() {
  if [ -f "$TP/capstone/lib/libcapstone.a" ] && [ -f "$TP/capstone/include/capstone/capstone.h" ]; then echo "capstone: cached"; return 0; fi
  echo "=== building capstone 5.0.6"
  rm -rf /tmp/capstone
  if ! git clone --depth 1 --branch 5.0.6 https://github.com/capstone-engine/capstone.git /tmp/capstone 2>&1 | tail -2; then
    echo "capstone: clone failed"; return 0
  fi
  mkdir -p "$TP/capstone/lib" "$TP/capstone/include/capstone"
  if ! cmake -S /tmp/capstone -B /tmp/capstone/build \
      -DCMAKE_SYSTEM_NAME=iOS -DCMAKE_SYSTEM_PROCESSOR=arm64 -DCMAKE_OSX_DEPLOYMENT_TARGET="$MINVER" -DCMAKE_OSX_ARCHITECTURES="$ARCH" \
      -DCMAKE_BUILD_TYPE=Release -DCAPSTONE_BUILD_SHARED=OFF -DCAPSTONE_BUILD_TESTS=OFF \
      -DCAPSTONE_BUILD_MACOS_THIN=ON -DCAPSTONE_BUILD_CSTOOL=OFF -DCAPSTONE_ARCHITECTURE_DEFAULT=OFF \
      -DCAPSTONE_AARCH64_SUPPORT=ON -DCAPSTONE_ARM_SUPPORT=ON -DCAPSTONE_X86_SUPPORT=ON \
      >/tmp/capstone_cfg.log 2>&1; then
    echo "capstone: cmake config failed"; tail -10 /tmp/capstone_cfg.log; return 0
  fi
  if ! cmake --build /tmp/capstone/build -j4 >/tmp/capstone_build.log 2>&1; then
    echo "capstone: build failed"; tail -10 /tmp/capstone_build.log; return 0
  fi
  local lib=$(find /tmp/capstone/build -name 'libcapstone.a' | head -1)
  if [ -z "$lib" ]; then echo "capstone: libcapstone.a not found"; return 0; fi
  cp "$lib" "$TP/capstone/lib/libcapstone.a"
  cp /tmp/capstone/include/capstone.h "$TP/capstone/include/" || true
  cp /tmp/capstone/include/capstone/*.h "$TP/capstone/include/capstone/" || true
  echo "capstone: ok $(ls -l "$TP/capstone/lib/libcapstone.a" | awk '{print $5}')"
}

for w in $WANT; do
  case "$w" in
    lua) build_lua ;;
    capstone) build_capstone ;;
  esac
done
echo "=== deps done"
ls -l "$TP/lua/lib" "$TP/capstone/lib" 2>/dev/null || true
