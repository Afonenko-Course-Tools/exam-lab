#!/usr/bin/env python3
"""Отфильтрованный отчёт по текущему alerts.json для оператора VM103."""

import json
import sys
from collections import deque


REASONS = {
    "110612": "Установлена служба",
    "110613": "Изменён тип запуска службы",
    "110614": "Создано задание планировщика",
    "110616": "AppLocker отклонил запуск программы Guest",
    "110617": "AppLocker отклонил MSI или сценарий Guest",
    "110615": "Изменено задание планировщика",
}


def summarize(event):
    rule = str(event.get("rule", {}).get("id"))
    if rule not in REASONS:
        return
    system = event["data"]["win"]["system"]
    expected = 6103 + int(rule) - 110612
    if (
        system["channel"] != "Application"
        or system["providerName"] != "ExamLab-Alert"
        or int(system["eventID"]) != expected
    ):
        return
    agent = event["agent"]
    return {
        "время": event["timestamp"],
        "ПК": agent.get("name", ""),
        "агент": agent["id"],
        "событие": REASONS[rule],
        "правило": rule,
        "номер Application": int(system["eventRecordID"]),
    }


if __name__ == "__main__":
    recent = deque(maxlen=50)
    for line in sys.stdin:
        try:
            row = summarize(json.loads(line))
        except (KeyError, TypeError, ValueError, AttributeError):
            continue
        if row:
            recent.append(row)
    for row in recent:
        print(json.dumps(row, ensure_ascii=False))
    if not recent:
        print("В переданной выборке событий ExamLab 110612–110617 нет.")
