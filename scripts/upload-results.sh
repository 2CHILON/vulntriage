#!/bin/bash
set -euo pipefail

# upload-results.sh - Upload SARIF files and run VulnTriage pipeline
# Usage: bash upload-results.sh [out_dir=scan-output] [base_url=http://localhost:8080] [scan_id]

out_dir="${1:-scan-output}"
base_url="${2:-http://localhost:8080}"
scan_id="${3:-ci-$(date +%s)}"

# Validate scan_id
if ! echo "$scan_id" | grep -qE '^[A-Za-z0-9_.-]{1,64}$'; then
  echo "ERROR: scan_id invalid (must be 1-64 chars matching [A-Za-z0-9_.-]): $scan_id"
  exit 1
fi

trivy_file="$out_dir/trivy.sarif"
semgrep_file="$out_dir/semgrep.sarif"

echo "Scan ID: $scan_id"
echo "Output directory: $out_dir"
echo "Base URL: $base_url"
echo ""

# Check files exist
if [ ! -f "$trivy_file" ]; then
  echo "ERROR: $trivy_file not found"
  exit 1
fi
if [ ! -f "$semgrep_file" ]; then
  echo "ERROR: $semgrep_file not found"
  exit 1
fi

# Wait for health
echo "Waiting for orchestrator health..."
max_retries=120
retry_count=0
while [ $retry_count -lt $max_retries ]; do
  status=$(curl -s -o /dev/null -w "%{http_code}" "$base_url/health" 2>/dev/null || echo "000")
  if [ "$status" = "200" ]; then
    echo "✓ Orchestrator is ready"
    break
  fi
  retry_count=$((retry_count + 1))
  if [ $retry_count -eq $max_retries ]; then
    echo "ERROR: Orchestrator health check failed after $max_retries attempts"
    exit 1
  fi
  sleep 1
done

echo ""
echo "=== Uploading scan results ==="

# Read SARIF files
trivy_sarif=$(jq -c . "$trivy_file")
semgrep_sarif=$(jq -c . "$semgrep_file")

# Upload both SARIF files in a single scan
echo "Uploading Trivy and Semgrep results as scan $scan_id..."
upload_response=$(mktemp)
trap "rm -f $upload_response" EXIT

# Use temp file for Trivy payload (may be too large for command line)
trivy_payload=$(mktemp)
trap "rm -f $trivy_payload $upload_response" EXIT

# Build Trivy payload by reading the file directly (avoids large argument issue)
jq --arg scan_id "$scan_id" --arg tool_name "trivy" \
  '{scan_id: $scan_id, tool_name: $tool_name, sarif_data: .}' \
  "$trivy_file" > "$trivy_payload"

http_code=$(curl --fail-with-body -s -w "%{http_code}" -X POST "$base_url/api/v1/scans" \
  -H "Content-Type: application/json" \
  -d @"$trivy_payload" -o "$upload_response" || echo "FAILED")

if [ "$http_code" != "200" ] && [ "$http_code" != "201" ]; then
  echo "ERROR: Upload Trivy failed with HTTP $http_code"
  cat "$upload_response"
  exit 1
fi

echo "✓ Trivy uploaded"
jq . "$upload_response" > "$out_dir/upload-trivy.json"

# Use temp file for Semgrep payload (may be too large for command line)
semgrep_payload=$(mktemp)
trap "rm -f $semgrep_payload $upload_response" EXIT

# Build Semgrep payload by reading the file directly (avoids large argument issue)
jq --arg scan_id "$scan_id" --arg tool_name "semgrep" \
  '{scan_id: $scan_id, tool_name: $tool_name, sarif_data: .}' \
  "$semgrep_file" > "$semgrep_payload"

http_code=$(curl --fail-with-body -s -w "%{http_code}" -X POST "$base_url/api/v1/scans" \
  -H "Content-Type: application/json" \
  -d @"$semgrep_payload" -o "$upload_response" || echo "FAILED")

if [ "$http_code" != "200" ] && [ "$http_code" != "201" ]; then
  echo "ERROR: Upload Semgrep failed with HTTP $http_code"
  cat "$upload_response"
  exit 1
fi

echo "✓ Semgrep uploaded"
jq . "$upload_response" > "$out_dir/upload-semgrep.json"

echo ""
echo "=== Running dedupe ==="

dedupe_response=$(mktemp)
trap "rm -f $dedupe_response $upload_response" EXIT

http_code=$(curl --fail-with-body -s -w "%{http_code}" -X POST "$base_url/api/v1/scans/$scan_id/dedupe" \
  -H "Content-Type: application/json" \
  -d '{}' -o "$dedupe_response" || echo "FAILED")

if [ "$http_code" != "200" ]; then
  echo "ERROR: Dedupe failed with HTTP $http_code"
  cat "$dedupe_response"
  exit 1
fi

echo "✓ Dedupe complete"
jq . "$dedupe_response" > "$out_dir/dedupe-result.json"

echo ""
echo "=== Running analysis ==="

analysis_response=$(mktemp)
trap "rm -f $analysis_response $dedupe_response $upload_response" EXIT

http_code=$(curl --fail-with-body -s -w "%{http_code}" -X POST "$base_url/api/v1/scans/$scan_id/analyze" \
  -H "Content-Type: application/json" \
  -d '{}' -o "$analysis_response" || echo "FAILED")

if [ "$http_code" != "200" ]; then
  echo "ERROR: Analysis failed with HTTP $http_code"
  cat "$analysis_response"
  exit 1
fi

echo "✓ Analysis complete"
jq . "$analysis_response" > "$out_dir/analyze-result.json"

echo ""
echo "=== Running scoring ==="

score_response=$(mktemp)
trap "rm -f $score_response $analysis_response $dedupe_response $upload_response" EXIT

http_code=$(curl --fail-with-body -s -w "%{http_code}" -X POST "$base_url/api/v1/scans/$scan_id/score" \
  -H "Content-Type: application/json" \
  -d '{}' -o "$score_response" || echo "FAILED")

if [ "$http_code" != "200" ]; then
  echo "ERROR: Scoring failed with HTTP $http_code"
  cat "$score_response"
  exit 1
fi

echo "✓ Scoring complete"
jq . "$score_response" > "$out_dir/score-result.json"

echo ""
echo "=== Running issues (dry-run preview) ==="

issues_response=$(mktemp)
trap "rm -f $issues_response $score_response $analysis_response $dedupe_response $upload_response" EXIT

http_code=$(curl --fail-with-body -s -w "%{http_code}" -X POST "$base_url/api/v1/scans/$scan_id/issues?dry_run=true&preview=true" \
  -H "Content-Type: application/json" \
  -d '{}' -o "$issues_response" || echo "FAILED")

if [ "$http_code" != "200" ]; then
  echo "ERROR: Issues preview failed with HTTP $http_code"
  cat "$issues_response"
  exit 1
fi

echo "✓ Issues preview complete (dry-run)"
jq . "$issues_response" > "$out_dir/issues-preview.json"

echo ""
echo "=== Pipeline Summary ==="

# Extract summary from issues response
created=$(jq -r '.created // 0' "$issues_response")
unchanged=$(jq -r '.unchanged // 0' "$issues_response")
updated=$(jq -r '.updated // 0' "$issues_response")
reopened=$(jq -r '.reopened // 0' "$issues_response")
skipped=$(jq -r '.skipped // 0' "$issues_response")

echo "Issues (dry-run preview):"
echo "  Created: $created"
echo "  Unchanged: $unchanged"
echo "  Updated: $updated"
echo "  Reopened: $reopened"
echo "  Skipped: $skipped"

# Print top 5 findings to GITHUB_STEP_SUMMARY if set
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  echo "" >> "$GITHUB_STEP_SUMMARY"
  echo "## VulnTriage Scan Results" >> "$GITHUB_STEP_SUMMARY"
  echo "" >> "$GITHUB_STEP_SUMMARY"
  
  # Get top 5 scored findings
  top_findings=$(jq -r '.results // [] | sort_by(.score) | reverse | .[0:5] | .[] | 
    "| \(.rank // 0) | \(.priority // "unknown") | \(.score // 0) | \(.file // "?"):\(.line // "?") | \(if .cve then .cve elif .cwe then .cwe else "finding" end) |"' \
    "$score_response" 2>/dev/null || echo "")
  
  if [ -n "$top_findings" ]; then
    echo "| Rank | Priority | Score | Location | Identifier |" >> "$GITHUB_STEP_SUMMARY"
    echo "|------|----------|-------|----------|------------|" >> "$GITHUB_STEP_SUMMARY"
    echo "$top_findings" >> "$GITHUB_STEP_SUMMARY"
  else
    echo "No scored findings found." >> "$GITHUB_STEP_SUMMARY"
  fi
fi

echo ""
echo "✓ All results saved to $out_dir/"
