import json, shlex, subprocess

configuration = subprocess.check_output(["qm", "config", "105"], text=True)
entries = dict(
    line.split(": ", 1) for line in configuration.splitlines() if ": " in line
)
arguments = shlex.split(entries.get("args", ""))
positions = [
    i + 1
    for i, arg in enumerate(arguments[:-1])
    if arg == "-netdev" and arguments[i + 1].startswith("user,id=examnet105,")
]
if len(positions) != 1:
    raise SystemExit("Ожидался один штатный usernet examnet105.")
index = positions[0]
network = arguments[index]
required = ("net=10.0.0.0/8", "host=10.0.2.2", "dhcpstart=10.0.2.15")
if any(value not in network.split(",") for value in required):
    raise SystemExit("Сеть VM105 изменилась: нужна новая ревизия.")
if "16022" in network:
    raise SystemExit("Порт стенда уже присутствует: ничего не менялось.")
arguments[index] = network + ",hostfwd=tcp:10.135.250.201:16022-10.0.2.15:22"
print(
    json.dumps(
        {
            "vm": 105,
            "Status": "ReviewOnly",
            "CandidateArgs": shlex.join(arguments),
            "FirewallFile": "windows-ssh-fixture.nft.example",
            "Order": [
                "проверить отсутствие занятого порта и одноимённой nft таблицы",
                "проверить и применить отдельный source-scoped nft filter",
                "только после ревизии остановить VM105 и применить CandidateArgs",
                "проверить Windows TCP peer address и фактический SSH с VM103",
                "при очистке сначала убрать hostfwd, затем только свою nft таблицу",
            ],
        },
        ensure_ascii=False,
    )
)
