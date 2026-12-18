"""Check source syntax without executing application modules or services."""
from pathlib import Path
import shutil
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
python_files = sorted(p for directory in ('proxy-manager', 'tests', 'scripts')
                      for p in (root / directory).rglob('*.py')
                      if not set(p.relative_to(root).parts) & {'.venv', 'venv', '__pycache__'})
js_files = sorted((root / 'proxy-manager/frontend/js').rglob('*.js'))
if not python_files or not js_files:
    sys.exit('Expected source files not found')
for path in python_files:
    compile(path.read_bytes(), str(path.relative_to(root)), 'exec')
node = shutil.which("node")
if node is None or not Path(node).is_absolute():
    sys.exit("Node.js not found on an absolute PATH entry")
node_path = Path(node).resolve(strict=True)
if not node_path.is_file():
    sys.exit("Node.js executable is not a regular file")
for path in js_files:
    subprocess.run([str(node_path), "--check", str(path)], check=True, timeout=30)
print(f'OK: {len(python_files)} Python files; {len(js_files)} JavaScript files')
