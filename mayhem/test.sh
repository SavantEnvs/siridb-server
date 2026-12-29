#!/usr/bin/env bash
#
# mayhem/test.sh — RUN upstream's unit tests (test/test_*, built by mayhem/build.sh into build/tests/).
# Each test asserts known answers (grammar validity, iso8601 timestamps, expression results, ...) and
# prints "OK" only when every assertion held; a binary that is neutered to exit(0) prints nothing, so
# it counts as failed here.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

passed=0; failed=0
shopt -s nullglob
tests=("$SRC"/build/tests/test_*)
if [ "${#tests[@]}" -eq 0 ]; then
  echo "no test binaries in build/tests (mayhem/build.sh did not build them)" >&2
  emit_ctrf siridb-unit 0 1 0
  exit 1
fi
for t in "${tests[@]}"; do
  out=$(cd "$SRC/test" && "$t" 2>&1); rc=$?
  echo "$out"
  if [ "$rc" -eq 0 ] && grep -q "Testing .*OK" <<<"$out" && ! grep -q "FAILED" <<<"$out"; then
    passed=$((passed+1))
  else
    failed=$((failed+1)); echo "FAILED: $t (rc=$rc)" >&2
  fi
done
emit_ctrf siridb-unit "$passed" "$failed" 0
