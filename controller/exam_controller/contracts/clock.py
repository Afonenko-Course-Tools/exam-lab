"""Единый источник текущего времени; заменяется в тестах."""

from datetime import datetime
from datetime import timezone


def utc_now():
    return datetime.now(timezone.utc)
