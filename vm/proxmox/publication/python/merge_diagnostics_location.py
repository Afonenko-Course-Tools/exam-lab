import re
import sys
from pathlib import Path

template, current, output = map(Path, sys.argv[1:])
pattern = r"(?ms)^        location = /a \{\n.*?^        \}\n"
block = re.search(pattern, template.read_text()).group()
config = current.read_text()
if re.search(pattern, config):
    config = re.sub(pattern, lambda _: block, config, count=1)
else:
    fallback = "        location / { return 404; }"
    if config.count(fallback) != 1:
        raise SystemExit("Не найден однозначный завершающий маршрут HTTP bootstrap.")
    config = config.replace(fallback, block + "\n" + fallback)
output.write_text(config)
