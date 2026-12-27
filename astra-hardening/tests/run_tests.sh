#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONDONTWRITEBYTECODE=1
find . -type f -name '*.sh' -print0 | xargs -0 -n1 bash -n
python3 - <<'PY'
import ast
from pathlib import Path
files=list(Path('.').rglob('*.py'))
for f in files:
    ast.parse(f.read_text(encoding='utf-8'), filename=str(f))
print(f'OK: Python syntax ({len(files)} files)')
PY
bash tests/test_cli.sh
bash tests/test_login_defs.sh
bash tests/test_permissions.sh
bash tests/test_rc3.sh
bash tests/test_rc5.sh
bash tests/test_rc6.sh
bash tests/test_astra_controls.sh
python3 tests/test_policy_edit.py
python3 tests/test_gui.py
bash tests/test_extended.sh
bash tests/test_rc2.sh
python3 tests/test_export.py
echo 'OK: all local fixture tests completed; this is not a target Astra Linux acceptance test'
