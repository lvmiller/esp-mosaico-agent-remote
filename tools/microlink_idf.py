"""ESP-IDF 6.2 component manager wrapper for the Stage A probe only."""

from pathlib import Path
import subprocess
import sys

from microlink import verify_lock


if __name__ == '__main__':
    module, *args = sys.argv[1:]
    if module != 'idf_component_manager.prepare_components':
        raise SystemExit(f'Unexpected IDF component manager: {module}')
    result = subprocess.run([sys.executable, '-m', module, *args])
    # IDF loads the generated component list on success and on Kconfig retry (10).
    # Check it before IDF can evaluate any resolved component's CMakeLists.txt.
    if result.returncode in (0, 10) and 'prepare_dependencies' in args:
        lock, = (arg.split('=', 1)[1] for arg in args if arg.startswith('--lock_path='))
        verify_lock(Path(lock), pending_kconfig=result.returncode == 10)
    raise SystemExit(result.returncode)
