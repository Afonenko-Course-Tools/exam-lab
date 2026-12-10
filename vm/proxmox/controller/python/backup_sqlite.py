from contextlib import closing
from pathlib import Path
import sqlite3
import sys

source = Path(sys.argv[1]).as_uri() + "?mode=ro"
with (
    closing(sqlite3.connect(source, uri=True)) as old,
    closing(sqlite3.connect(sys.argv[2])) as new,
):
    old.backup(new)
    if new.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
        raise SystemExit("Копия SQLite не прошла проверку целостности.")
