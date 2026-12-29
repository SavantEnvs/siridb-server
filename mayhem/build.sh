#!/usr/bin/env bash
#
# mayhem/build.sh — build siridb-server's sources instrumented (ASan+UBSan, halting, DWARF 3) into
# build/fuzz/libsiri.a, link each harness in mayhem/harnesses against it (fuzzer + -standalone), and
# build upstream's unit tests (test/test_*) with NORMAL flags into build/tests/ for mayhem/test.sh.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}"; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
cd "$SRC"

# Relaxed UBSan check (only this one; ASan and every other UBSan check stay on and halting): upstream's
# QPack and points code read unaligned uint16/32/64 through casted pointers all over (qpack.c, points.c),
# which is benign on the x86/arm64 targets and would stop every input that decodes an integer.
[ -z "$SANITIZER_FLAGS" ] || SANITIZER_FLAGS="$SANITIZER_FLAGS -fno-sanitize=alignment"

CLERI=/opt/toolchains/deps/libcleri-0.12.2
OUT=$SRC/build/fuzz
OUT_FUZZ_CLERI=$OUT/libcleri-fuzz.a
INC="-I$SRC/include -I$CLERI/include"
TLIBS="$CLERI/lib/libcleri.a -lm -lpcre2-8 -luuid -luv -lyajl -lcrypt"
LIBS="$OUT_FUZZ_CLERI -lm -lpcre2-8 -luuid -luv -lyajl -lcrypt"
mkdir -p "$OUT/obj" "$SRC/build/tests"

# 0) libcleri (the query parser, which IS the fuzzed code for fuzz_query) rebuilt from the cached pinned
#    source with the fuzz flags, out of tree; the uninstrumented libcleri.a stays for the unit tests.
mkdir -p "$OUT/cleri"
for f in "$CLERI"/src/src/*.c; do
  # shellcheck disable=SC2086
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link -O1 -DNDEBUG -I"$CLERI/src/inc" -c "$f" \
      -o "$OUT/cleri/$(basename "$f" .c).o"
done
rm -f "$OUT/libcleri-fuzz.a"; ar rcs "$OUT/libcleri-fuzz.a" "$OUT"/cleri/*.o

# 1) the project (everything but main.c), sanitized
compile() {
  local f=$1 o="$OUT/obj/$(echo "${1#src/}" | tr / _ | sed 's/\.c$/.o/')"
  local extra=""
  # points.c zips int64 deltas as `(uint64_t) (a > b) ? a - b : b - a` on full-range values; the signed
  # subtraction wraps by design (benign), so only this check is relaxed, only for that file.
  [ -z "$SANITIZER_FLAGS" ] || [ "$f" != src/siri/db/points.c ] || extra="-fno-sanitize=signed-integer-overflow"
  # shellcheck disable=SC2086
  $CC $SANITIZER_FLAGS $extra $DEBUG_FLAGS -fsanitize=fuzzer-no-link -O1 -std=gnu99 $INC -c "$f" -o "$o"
}
export -f compile; export CC SANITIZER_FLAGS DEBUG_FLAGS INC OUT SRC
find src -name '*.c' | sort | xargs -P "$MAYHEM_JOBS" -I{} bash -c 'compile {}'
rm -f "$OUT/libsiri.a"
ar rcs "$OUT/libsiri.a" "$OUT"/obj/*.o

# 2) harnesses: fuzzer + standalone reproducer
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.c -o "$OUT/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"
for h in query qpack json2qp cfg time points points_double; do
  src=$h; defs=""; [ "$h" != points_double ] || { src=points; defs="-DPOINTS_DOUBLE"; }
  # shellcheck disable=SC2086
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS -O1 -std=gnu99 $INC $LIB_FUZZING_ENGINE \
      $defs mayhem/harnesses/fuzz_$src.c "$OUT/lsan_off.o" "$OUT/libsiri.a" $LIBS -o "$SRC/fuzz_$h"
  # shellcheck disable=SC2086
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS -O1 -std=gnu99 $INC \
      $defs mayhem/harnesses/fuzz_$src.c "$OUT/standalone_main.o" "$OUT/lsan_off.o" "$OUT/libsiri.a" $LIBS \
      -o "$SRC/fuzz_$h-standalone"
done

# 3) upstream's unit tests with NORMAL flags (what test/test.sh does, minus valgrind)
cd "$SRC/test"
for d in test_*/; do
  d=${d%/}
  [ -f "$d/sources" ] || continue
  # shellcheck disable=SC2046,SC2086
  $CC -I../include -I$CLERI/include -O0 -g -Wall -std=gnu99 $COVERAGE_FLAGS "$d/$d.c" $(cat "$d/sources") \
      $TLIBS -o "$SRC/build/tests/$d"
done
