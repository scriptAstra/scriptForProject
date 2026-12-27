#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
grep -q "auditctl --signal HUP" modules/audit.sh
grep -q "grub-var-apply" modules/kernel.sh
grep -q "def grub_var_transform" lib/policy_edit.py
grep -q "afick_database_files_present" modules/integrity.sh
grep -q "conflict:" modules/access.sh
echo "OK: RC6 source regression assertions"
