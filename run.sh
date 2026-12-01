#!/usr/bin/env bash
set -euo pipefail

usage() {
	cat >&2 <<'EOF'
Usage: run.sh <binary> <output-directory>

Runs BinDSA on one binary and writes targets.txt, solved_copy.jsonl,
mem_access.txt, globalregion.txt, and a decompiled/ directory to the output
directory.

Set GHIDRA_HOME to the Ghidra installation directory, or set
GHIDRA_ANALYZE_HEADLESS to the analyzeHeadless executable path. Set
GHIDRA_MAXMEM to override Ghidra's default Java heap (for example, 4G).
EOF
}

if [[ $# -ne 2 ]]; then
	usage
	exit 2
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
BINARY="$(realpath -- "$1")"
OUTPUT_DIR="$(mkdir -p -- "$2" && cd -- "$2" && pwd)"

if [[ ! -f "$BINARY" || ! -r "$BINARY" ]]; then
	echo "Error: binary is not a readable file: $BINARY" >&2
	exit 2
fi

if [[ -n "${GHIDRA_ANALYZE_HEADLESS:-}" ]]; then
	ANALYZE_HEADLESS="$GHIDRA_ANALYZE_HEADLESS"
else
	GHIDRA_HOME="${GHIDRA_HOME:-}"
	if [[ -z "$GHIDRA_HOME" ]]; then
	echo "Error: set GHIDRA_HOME or GHIDRA_ANALYZE_HEADLESS" >&2
		usage
		exit 2
	fi
	ANALYZE_HEADLESS="$GHIDRA_HOME/support/analyzeHeadless"
fi

if [[ ! -x "$ANALYZE_HEADLESS" ]]; then
	echo "Error: analyzeHeadless is not executable: $ANALYZE_HEADLESS" >&2
	exit 2
fi

# Keep the temporary Ghidra project out of the requested results directory.
PROJECT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/bindsa-project.XXXXXX")"
trap 'rm -rf -- "$PROJECT_DIR"' EXIT
PROJECT_NAME="$(basename -- "$BINARY")"
SCRIPT_PATH="$PROJECT_DIR/scripts"
mkdir -p -- "$SCRIPT_PATH"
cp -- "$SCRIPT_DIR"/*.java "$SCRIPT_PATH/"
cp -- "$SCRIPT_DIR"/*.jar "$SCRIPT_PATH/"
GHIDRA_ARGS=(
	"$PROJECT_DIR" "$PROJECT_NAME"
	-import "$BINARY"
	-overwrite
	-scriptPath "$SCRIPT_PATH"
	-preScript "$SCRIPT_PATH/SetAutoAnalysisOptions.java"
	-postScript "$SCRIPT_PATH/IndirectCallTargetResolving.java" "$OUTPUT_DIR"
)

LAUNCH_SCRIPT="$(dirname -- "$ANALYZE_HEADLESS")/launch.sh"
if [[ ! -x "$LAUNCH_SCRIPT" ]]; then
	echo "Error: Ghidra launch.sh is not executable: $LAUNCH_SCRIPT" >&2
	exit 2
fi
VM_ARGS="-XX:ParallelGCThreads=2 -XX:CICompilerCount=2 -Djava.awt.headless=true"
MAXMEM="${GHIDRA_MAXMEM:-2G}"
"$LAUNCH_SCRIPT" fg jdk Ghidra-Headless "$MAXMEM" "$VM_ARGS" \
	ghidra.app.util.headless.AnalyzeHeadless "${GHIDRA_ARGS[@]}"
