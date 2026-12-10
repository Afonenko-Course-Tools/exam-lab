"""Протокол локального подключения и неизменяемая область экзамена."""

from socket import AF_UNIX
from socket import SOCK_STREAM
from dataclasses import dataclass
import json
import os
from socket import socket


@dataclass(frozen=True)
class ExamScope:
    exam_id: str
    generation: int = 0


def call(args, action, *, exam_id=None, **fields):
    request = {
        "action": action,
        "examId": exam_id or args.exam,
        "version": args.version,
        **fields,
    }
    with socket(AF_UNIX, SOCK_STREAM) as connection:
        connection.settimeout(8)
        connection.connect(os.fspath(args.socket))
        connection.sendall(json.dumps(request).encode("utf-8") + b"\n")
        with connection.makefile("rb") as response:
            line = response.readline(524_289)
        if not line.endswith(b"\n") or len(line) > 524_288:
            raise ValueError("Контроллер не вернул полный ответ")
        reply = json.loads(line.decode("utf-8"))
    if "error" in reply:
        raise ValueError(reply["error"])
    return reply["result"]
