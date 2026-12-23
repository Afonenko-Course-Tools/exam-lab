"""Разовая проверка из доверенного окружения Gateway. Вызов только вне опроса ПК."""

import argparse
import ast
import http.client
import json
from pathlib import Path
import re
import ssl
import tempfile
from urllib.parse import urlsplit

from exam_controller.contracts import clock
from exam_controller.contracts.constants import IDENTIFIER
from exam_controller.contracts.validation import unique_keys, valid_code
from exam_controller.exams.route import route_decision
from exam_controller.persistence.database import private_directory


def constants(path):
    tree = ast.parse(path.read_bytes())
    return {
        target.id: node.value.value
        for node in tree.body if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant)
        for target in node.targets if isinstance(target, ast.Name)
    }


def timeouts(gateway, nginx):
    binding = constants(gateway / "binding.py")
    store = constants(gateway / "store.py")
    return {"ack": binding["ACK_TIMEOUT"], "request": binding["TIMEOUT"],
            "lifetime": store["ADMISSION_TTL"], "nginx": nginx_timeout(nginx.read_text())}


def nginx_timeout(config):
    config = re.sub(r"#[^\n]*", "", config)
    locations = re.findall(r"location\s+=\s+/__verified_handoff\s*\{([^{}]*)\}", config)
    if len(locations) != 1 or locations[0].count("proxy_read_timeout") != 1:
        raise ValueError("Нет однозначной настройки внутреннего запроса")
    match = re.search(r"\bproxy_read_timeout\s+(\d+)s\s*;", locations[0])
    if not match:
        raise ValueError("Не подтверждён срок ожидания Nginx")
    return int(match[1])


def get(url, ca, proxy=None):
    """Без cookies, авторизации, перехода по Location и переменных прокси."""
    endpoint = urlsplit(url)
    if (endpoint.scheme != "https" or not endpoint.hostname or endpoint.username is not None
            or endpoint.fragment):
        raise ValueError("Ожидается HTTPS без учётных данных")
    host, port = proxy or (endpoint.hostname, endpoint.port or 443)
    connection = http.client.HTTPSConnection(host, int(port), timeout=3, context=ssl.create_default_context(cafile=ca))
    try:
        if proxy:
            connection.set_tunnel(endpoint.hostname, endpoint.port or 443)
        path = endpoint.path or "/"
        connection.request("GET", path + ("?" + endpoint.query if endpoint.query else ""))
        response = connection.getresponse()
        return response.status, response.read(262145)
    finally:
        connection.close()


def bridge_ready():
    # Только внутренний адрес Compose. Не читать секрет и не вызывать зачисление.
    connection = http.client.HTTPConnection("pl", 3001, timeout=3)
    try:
        connection.request("GET", "/")
        return connection.getresponse().status == 401
    finally:
        connection.close()


def key_count(body):
    # Проверка запускается в окружении Gateway с его штатным разбором ключей.
    from gateway.contracts import Jwks
    from gateway.launch import platform_key_set

    if len(body) > 65536:
        raise ValueError("Слишком большой набор ключей Moodle")
    keys = Jwks.model_validate(json.loads(body, object_pairs_hook=unique_keys))
    kids = [key.get("kid") for key in keys.keys]
    if (not all(isinstance(kid, str) and kid for kid in kids) or len(set(kids)) != len(kids)
            or any("d" in key or "k" in key for key in keys.keys)):
        raise ValueError("Непригодный набор ключей Moodle")
    platform_key_set(keys)
    return sum(1 for key in keys.keys if key.get("kty") == "RSA" and key.get("alg", "RS256") == "RS256"
               and key.get("use", "sig") == "sig" and "verify" in key.get("key_ops", ["verify"]))


def probe(config, gateway, nginx):
    urls = config["urls"]
    proxy = (config["proxyHost"], config["proxyPort"])
    moodle = urlsplit(urls["login"])
    if (any(urlsplit(urls[k]).netloc != moodle.netloc for k in ("activity", "root", "jwks"))
            or urlsplit(urls["root"]).path != "/" or urlsplit(urls["root"]).query):
        raise ValueError("Разные узлы Moodle или подмена корня")
    squid = {key: get(urls[key], config["squidCA"], proxy)[0] for key in ("login", "activity", "root")}
    status, body = get(urls["jwks"], config["gatewayCA"])
    public = key_count(body) if status == 200 else 0
    return {"squid": {**squid, "tls": True}, "gateway": {**timeouts(gateway, nginx), "tls": True,
            "jwks": status, "keys": public}, "bridgeReady": bridge_ready()}


def check(directory, config, export, gateway, nginx):
    scope = config["examId"]
    if not valid_code(IDENTIFIER, scope) or not private_directory(directory.lstat()):
        raise ValueError("Проверьте имя экзамена и закрытый каталог отчётов")
    path = directory / f"{scope}.json"
    temporary = None
    try:
        data = json.loads(export.read_bytes(), object_pairs_hook=unique_keys)
        if data["examId"] != scope or config["target"]["activity"] != config["urls"]["activity"]:
            raise ValueError("Не совпадают маршруты")
        # Никогда не обновляем время решения PL локальным временем пробы.
        data.update(checkedTarget=config["target"], checkedRevision=config["revision"])
        data.update(probe(config, gateway, nginx))
        with tempfile.NamedTemporaryFile(dir=directory, delete=False, mode="w") as stream:
            temporary = Path(stream.name)
            json.dump(data, stream, allow_nan=False)
        temporary.replace(path)
    except Exception:
        # Немедленно отозвать старый положительный результат при ошибке пробы.
        path.unlink(missing_ok=True)
        raise
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return route_decision(directory, scope, clock.utc_now())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("directory", "config", "export", "gateway", "nginx"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    config = json.loads(args.config.read_bytes(), object_pairs_hook=unique_keys)
    result = check(args.directory, config, args.export, args.gateway, args.nginx)
    print(result["reason"])
    return 0 if result["ready"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
