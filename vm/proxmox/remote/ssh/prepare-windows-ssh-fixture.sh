#!/usr/bin/env bash
# Только чтение VM105: показать кандидат args. Не меняет VM, сеть или firewall.
set -euo pipefail
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
python3 "$script_dir/python/ssh_fixture_candidate.py"
