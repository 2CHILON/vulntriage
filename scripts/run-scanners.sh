#!/bin/bash
set -euo pipefail

# run-scanners.sh - Run Trivy and Semgrep on a target directory
# Usage: bash run-scanners.sh [target_dir=.] [out_dir=scan-output]

target_dir="${1:-.}"
out_dir="${2:-scan-output}"

# Windows Git Bash compatibility
export MSYS_NO_PATHCONV=1

# Create output directory
mkdir -p "$out_dir"

# Get absolute paths
if command -v pwd &> /dev/null && pwd -W &> /dev/null 2>&1; then
  # Windows Git Bash
  target_abs="$(cd "$target_dir" && pwd -W)"
  out_abs="$(cd "$out_dir" && pwd -W)"
else
  # Unix/Linux
  target_abs="$(cd "$target_dir" && pwd)"
  out_abs="$(cd "$out_dir" && pwd)"
fi

trivy_file="$out_dir/trivy.sarif"
semgrep_file="$out_dir/semgrep.sarif"

echo "Target directory: $target_abs"
echo "Output directory: $out_abs"
echo ""

# Find a working Python interpreter (python3 on Linux, python or py on Windows)
PY=""
for c in python3 python py; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c "import sys" >/dev/null 2>&1; then
    PY="$c"
    break
  fi
done
if [ -z "$PY" ]; then
  echo "ERROR: no working Python interpreter found"
  exit 1
fi

is_valid_json() {
  "$PY" -c "import json,sys; json.load(open(sys.argv[1], encoding='utf-8'))" "$1" 2>/dev/null
}

# Trivy
echo "Running Trivy (image: ${TRIVY_IMAGE:-aquasec/trivy:0.76.2})..."
docker run --rm \
  -v "$target_abs:/src:ro" \
  --name trivy-scan \
  -v "$out_abs:/out" \
  "${TRIVY_IMAGE:-aquasec/trivy:0.76.2}" \
  fs \
  --format sarif \
  --severity CRITICAL,HIGH,MEDIUM \
  --skip-dirs '**/.venv,**/node_modules,.git,scan-output' \
  -o /out/trivy.sarif \
  --scanners vuln \
  /src



if [ ! -f "$trivy_file" ] || [ ! -s "$trivy_file" ]; then
  echo "ERROR: trivy.sarif not created or empty"
  exit 1
fi

if ! is_valid_json "$trivy_file"; then
  echo "ERROR: trivy.sarif is not valid JSON"
  exit 1
fi

trivy_size=$(wc -c < "$trivy_file")
echo "✓ Trivy complete: $trivy_file ($trivy_size bytes)"
echo ""

# Semgrep (output goes through a shell redirect: Semgrep's own -o flag hung on Windows)
echo "Running Semgrep (image: ${SEMGREP_IMAGE:-semgrep/semgrep:1.185.0})..."
docker run --rm \
  --name semgrep-scan \
  -v "$target_abs:/src:ro" \
  -w /src \
  "${SEMGREP_IMAGE:-semgrep/semgrep:1.185.0}" \
  semgrep scan \
  --config p/default \
  --metrics=off \
  --disable-version-check \
  --quiet \
  --sarif \
  --exclude .git --exclude node_modules --exclude .venv --exclude scan-output \
  . > "$semgrep_file"

if [ ! -f "$semgrep_file" ] || [ ! -s "$semgrep_file" ]; then
  echo "ERROR: semgrep.sarif not created or empty"
  exit 1
fi

if ! is_valid_json "$semgrep_file"; then
  echo "ERROR: semgrep.sarif is not valid JSON"
  exit 1
fi

semgrep_size=$(wc -c < "$semgrep_file")
echo "✓ Semgrep complete: $semgrep_file ($semgrep_size bytes)"
echo ""

echo "All scans completed successfully."
