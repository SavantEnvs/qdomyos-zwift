#!/usr/bin/env bash
# mayhem/build.sh — qdomyos-zwift fuzz targets + functional suite.
#
# The app is one Qt5 monolith (bluetooth, QML, charts, ...); the parsers fuzzed here are the parts
# of it that compile on their own, so each is built straight from its upstream sources:
#   fuzz_dircon_packet  src/devices/dircon/dirconpacket.cpp   (Wahoo DIRCON TCP framing)
#   fuzz_mdns_packet    src/qmdnsengine/src/src/*.cpp           (mDNS packet parser)
#   fuzz_fit_decode     src/fit-sdk/*.cpp                       (FIT file decoder)
# The suite: qmdnsengine's own QtTest TestDns/TestCache (normal flags) plus a DIRCON
# known-answer test (mayhem/selftest/).
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
cd "$SRC"

QT_CFLAGS="$(pkg-config --cflags Qt5Core Qt5Network) -fPIC"
QT_LIBS="$(pkg-config --libs Qt5Core Qt5Network)"
OUT="$SRC/mayhem/build-fuzz"     # gitignored by upstream's `*build-*`
mkdir -p "$OUT"
FLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS -O1 -std=c++17"

# 1) Project sources, sanitized + coverage-instrumented (fuzzer-no-link), into static archives.
build_lib() {  # build_lib <name> <extra cflags> <sources...>
    local name="$1" extra="$2"; shift 2
    local objs=() src obj
    mkdir -p "$OUT/$name"
    for src in "$@"; do
        obj="$OUT/$name/$(basename "${src%.*}").o"
        objs+=("$obj")
        echo "$CXX -c $src" ; "$CXX" $FLAGS -fsanitize=fuzzer-no-link $extra -c "$src" -o "$obj" &
        while [ "$(jobs -rp | wc -l)" -ge "$MAYHEM_JOBS" ]; do wait -n; done
    done
    wait
    rm -f "$OUT/lib$name.a"
    ar rcs "$OUT/lib$name.a" "${objs[@]}"
}
MDNS_INC="-I$SRC/src/qmdnsengine/src/include -I$SRC/src"
build_lib dircon "$QT_CFLAGS -I$SRC/src/devices/dircon" src/devices/dircon/dirconpacket.cpp
build_lib mdns "$QT_CFLAGS $MDNS_INC -DQMDNSENGINE_LIBRARY" \
    src/qmdnsengine/src/src/dns.cpp src/qmdnsengine/src/src/message.cpp \
    src/qmdnsengine/src/src/query.cpp src/qmdnsengine/src/src/record.cpp \
    src/qmdnsengine/src/src/bitmap.cpp src/qmdnsengine/src/src/mdns.cpp
build_lib fit "-I$SRC/src/fit-sdk" src/fit-sdk/*.cpp

"$CXX" $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$OUT/lsan_off.o"
"$CC" $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"

# 2) Harnesses: libFuzzer binary + run-once standalone reproducer.
link_harness() {  # link_harness <name> <lib> <cflags> <libs>
    local name="$1" lib="$2" cflags="$3" libs="$4"
    "$CXX" $FLAGS $cflags -c "mayhem/harnesses/$name.cpp" -o "$OUT/$name.o"
    "$CXX" $FLAGS $LIB_FUZZING_ENGINE "$OUT/$name.o" "$OUT/lib$lib.a" "$OUT/lsan_off.o" $libs -o "$SRC/mayhem/$name"
    "$CXX" $FLAGS "$OUT/standalone_main.o" "$OUT/$name.o" "$OUT/lib$lib.a" "$OUT/lsan_off.o" $libs -o "$SRC/mayhem/$name-standalone"
}
link_harness fuzz_dircon_packet dircon "$QT_CFLAGS -I$SRC/src/devices/dircon" "$QT_LIBS"
link_harness fuzz_mdns_packet mdns "$QT_CFLAGS $MDNS_INC" "$QT_LIBS"
link_harness fuzz_fit_decode fit "-I$SRC/src/fit-sdk" ""

# 3) Functional suite, NORMAL flags (no sanitizers, no fuzzer instrumentation).
TB="$SRC/mayhem/build-tests"
# qmdnsengine's tests: TestDns (the packet parser/writer fuzzed above) and TestCache. Its CMake
# build also compiles hostname/provider.cpp, which qdomyos-zwift patched to need the app's
# settings/IP helpers, so these two tests are compiled directly (moc'd here, like CMake would).
MOC="$(pkg-config --variable=host_bins Qt5Core)/moc"
QT_TEST_CFLAGS="$(pkg-config --cflags Qt5Core Qt5Network Qt5Test) -fPIC"
QT_TEST_LIBS="$(pkg-config --libs Qt5Core Qt5Network Qt5Test)"
MDNS_SRC=src/qmdnsengine/src/src
mkdir -p "$TB/qmdnsengine"
"$MOC" src/qmdnsengine/src/include/qmdnsengine/cache.h -o "$TB/qmdnsengine/moc_cache.cpp"
"$MOC" "$MDNS_SRC/cache_p.h" -o "$TB/qmdnsengine/moc_cache_p.cpp"
MDNS_LIB_SRCS="$MDNS_SRC/dns.cpp $MDNS_SRC/message.cpp $MDNS_SRC/query.cpp $MDNS_SRC/record.cpp $MDNS_SRC/bitmap.cpp $MDNS_SRC/mdns.cpp $MDNS_SRC/cache.cpp $TB/qmdnsengine/moc_cache.cpp $TB/qmdnsengine/moc_cache_p.cpp"
for t in TestDns TestCache; do
    "$MOC" "src/qmdnsengine/tests/$t.cpp" -o "$TB/qmdnsengine/$t.moc"
    "$CXX" -O2 -std=c++17 $COVERAGE_FLAGS $QT_TEST_CFLAGS $MDNS_INC -I"$MDNS_SRC" -I"$TB/qmdnsengine" \
        "src/qmdnsengine/tests/$t.cpp" $MDNS_LIB_SRCS $QT_TEST_LIBS -o "$TB/qmdnsengine/$t"
done
"$CXX" -O2 -std=c++17 $COVERAGE_FLAGS $QT_CFLAGS -I"$SRC/src/devices/dircon" \
    mayhem/selftest/dircon_known_answer.cpp src/devices/dircon/dirconpacket.cpp \
    $QT_LIBS -o "$TB/dircon_known_answer"
