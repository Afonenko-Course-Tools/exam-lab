"""Подставляет уже проверенные параметры в systemd unit контроллера."""

from pathlib import Path
import sys

template, user, command, output = sys.argv[1:]
text = (
    Path(template)
    .read_text()
    .replace("@SERVICE_USER@", user)
    .replace("@EXEC_START@", command)
)
Path(output).write_text(text)
