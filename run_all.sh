#!/usr/bin/env bash
set -euo pipefail

usage() {
	cat >&2 <<'EOF'
Usage: run_all.sh [output-directory]

Runs run.sh once for every file in data/x86_32/, writing each binary's results to
<output-directory>/<binary-name>/. The default output directory is ./out.

Set BIN_DIR to use a different input directory, such as data/x86_64/. Set
GHIDRA_HOME or GHIDRA_ANALYZE_HEADLESS as described by run.sh.
EOF
}

if [[ $# -gt 1 ]]; then
	usage
	exit 2
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="${BIN_DIR:-$SCRIPT_DIR/data/x86_32}"
OUTPUT_DIR="${1:-$SCRIPT_DIR/out}"

if [[ ! -d "$BIN_DIR" ]]; then
	echo "Error: binary directory does not exist: $BIN_DIR" >&2
	exit 2
fi

mkdir -p -- "$OUTPUT_DIR"
OUTPUT_DIR="$(cd -- "$OUTPUT_DIR" && pwd)"

shopt -s nullglob
binaries=("$BIN_DIR"/*)
if [[ ${#binaries[@]} -eq 0 ]]; then
	echo "Error: no files found in binary directory: $BIN_DIR" >&2
	exit 2
fi

failed=()
processed=0
for binary in "${binaries[@]}"; do
	[[ -f "$binary" ]] || continue
	name="$(basename -- "$binary")"
	processed=$((processed + 1))
	echo "===== START $name ($(date -Is)) ====="
	if "$SCRIPT_DIR/run.sh" "$binary" "$OUTPUT_DIR/$name"; then
		echo "===== END $name ($(date -Is)) ====="
	else
		status=$?
		echo "===== FAILED $name (exit $status; $(date -Is)) =====" >&2
		failed+=("$name")
	fi
done

if [[ $processed -eq 0 ]]; then
	echo "Error: no regular files found in binary directory: $BIN_DIR" >&2
	exit 2
fi

if [[ ${#failed[@]} -gt 0 ]]; then
	echo "Failed binaries: ${failed[*]}" >&2
	exit 1
fi
