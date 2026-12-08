#!/usr/bin/env bash
# mayhem/test.sh — run upstream SPIFFS's own functional suite (components/spiffs/spiffs/src/test:
# 89 tests that format/mount an emulated flash and assert file contents, sizes, GC and consistency
# results with TEST_CHECK). build.sh built it with normal flags into mayhem/out/spiffs-test.
# Counts come from the runner's own "N succeeded / M failed" report; no report = failure.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"
: "${SRC:=/mayhem}"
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

D="$SRC/mayhem/out/spiffs-test"
BIN="$D/build/linux_spiffs_test"
if [ ! -x "$BIN" ]; then
  echo "test.sh: $BIN missing — run mayhem/build.sh first" >&2
  emit_ctrf spiffs-testrunner 0 1 0
  exit 1
fi
mkdir -p "$D/test_data"
LOG=$(mktemp)
( cd "$D" && "$BIN" ) >"$LOG" 2>&1
rc=$?
tail -8 "$LOG"
passed=$(sed -n 's/^\([0-9][0-9]*\) succeeded$/\1/p' "$LOG" | tail -1)
failed=$(sed -n 's/^\([0-9][0-9]*\) failed$/\1/p' "$LOG" | tail -1)
stopped=$(sed -n 's/^\([0-9][0-9]*\) stopped$/\1/p' "$LOG" | tail -1)
ran=$(sed -n 's/^ran \([0-9][0-9]*\) tests$/\1/p' "$LOG" | tail -1)
rm -f "$LOG"
if [ -z "$passed" ] || [ -z "$failed" ] || [ -z "$ran" ] || [ "$ran" -eq 0 ]; then
  echo "test.sh: no test report from the SPIFFS runner (rc=$rc)" >&2
  emit_ctrf spiffs-testrunner 0 1 0
  exit 1
fi
failed=$(( failed + ${stopped:-0} ))
[ "$rc" -eq 0 ] || [ "$failed" -gt 0 ] || failed=1
emit_ctrf spiffs-testrunner "$passed" "$failed" 0
