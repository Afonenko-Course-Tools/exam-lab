"""Чтение неизменяемых локальных ресурсов установленного пакета."""

from importlib.resources import files


def read_resource(name):
    return files(__package__).joinpath(name).read_text(encoding="utf-8")
