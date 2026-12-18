#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

FAILURES=0

check_zero_comments() {
  local violations=0
  local f

  while IFS= read -r -d '' f; do
    if grep -nE '^[[:space:]]*(//|/\*|\*/)' "${f}" | grep -vE '^[0-9]+:[[:space:]]*//go:(embed|build)' >/dev/null 2>&1; then
      echo "COMMENT VIOLATION (Go): ${f}"
      grep -nE '^[[:space:]]*(//|/\*|\*/)' "${f}" | grep -vE '^[0-9]+:[[:space:]]*//go:(embed|build)' | head -n 5
      violations=$((violations + 1))
    fi
  done < <(find cmd internal web -maxdepth 5 -type f -name '*.go' -print0 2>/dev/null)

  while IFS= read -r -d '' f; do
    if grep -nE '^[[:space:]]*(//|/\*|\*/|<!--)' "${f}" >/dev/null 2>&1; then
      echo "COMMENT VIOLATION (TS/CSS): ${f}"
      grep -nE '^[[:space:]]*(//|/\*|\*/|<!--)' "${f}" | head -n 5
      violations=$((violations + 1))
    fi
  done < <(find web/src -type f \( -name '*.ts' -o -name '*.tsx' -o -name '*.css' \) -print0 2>/dev/null)

  while IFS= read -r -d '' f; do
    if grep -nE '^[[:space:]]*(--|/\*)' "${f}" >/dev/null 2>&1; then
      echo "COMMENT VIOLATION (SQL): ${f}"
      grep -nE '^[[:space:]]*(--|/\*)' "${f}" | head -n 5
      violations=$((violations + 1))
    fi
  done < <(find internal -type f -name '*.sql' -print0 2>/dev/null)

  while IFS= read -r -d '' f; do
    if awk 'NR>1 && /^[[:space:]]*#/ { print NR ":" $0; found=1 } END { exit !found }' "${f}" >/dev/null 2>&1; then
      echo "COMMENT VIOLATION (SH): ${f}"
      awk 'NR>1 && /^[[:space:]]*#/ { print NR ":" $0 }' "${f}" | head -n 5
      violations=$((violations + 1))
    fi
  done < <(find scripts -type f -name '*.sh' -print0 2>/dev/null)

  if [[ "${violations}" -gt 0 ]]; then
    echo "FAILED: Found ${violations} file(s) with comment violations."
    FAILURES=$((FAILURES + 1))
  else
    echo "PASS: Zero-Comments policy verified across .go, .ts, .tsx, .css, .sql, .sh."
  fi
}

check_zero_native_select() {
  local hits
  hits="$(grep -rnE '<select([[:space:]>]|$)' web/src/ 2>/dev/null || true)"
  if [[ -n "${hits}" ]]; then
    echo "FAILED: Native <select> tags detected in web/src/:"
    echo "${hits}"
    FAILURES=$((FAILURES + 1))
  else
    echo "PASS: Zero native <select> tags in web/src/."
  fi
}

check_zero_native_date_input() {
  local hits
  hits="$(grep -rnE 'type=["'\'']date["'\'']' web/src/ 2>/dev/null || true)"
  if [[ -n "${hits}" ]]; then
    echo "FAILED: Native <input type=\"date\"> detected in web/src/:"
    echo "${hits}"
    FAILURES=$((FAILURES + 1))
  else
    echo "PASS: Zero native <input type=\"date\"> controls in web/src/."
  fi
}

check_bash_syntax() {
  local f err=0
  while IFS= read -r -d '' f; do
    if ! bash -n "${f}"; then
      echo "FAILED: bash -n syntax error in ${f}"
      err=$((err + 1))
    fi
  done < <(find scripts -type f -name '*.sh' -print0 2>/dev/null)

  if [[ "${err}" -gt 0 ]]; then
    FAILURES=$((FAILURES + 1))
  else
    echo "PASS: All shell scripts passed bash -n syntax validation."
  fi
}

check_zero_comments
check_zero_native_select
check_zero_native_date_input
check_bash_syntax

if [[ "${FAILURES}" -gt 0 ]]; then
  echo "AUDIT FAILED (${FAILURES} check group(s) failed)."
  exit 1
fi

echo "ALL AUDIT CHECKS PASSED."
