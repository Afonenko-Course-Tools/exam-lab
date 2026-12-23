"""Локальная проверка чтения JWKS на установленном пакете Gateway без запросов."""
import json

from joserfc.jwk import RSAKey

from exam_controller.application.route_check import key_count


def check():
    public = RSAKey.generate_key(2048, parameters={"kid": "test"}).as_dict(private=False)
    assert key_count(json.dumps({"keys": [public]}).encode()) == 1
    for invalid in ([], [public, public], [{**public, "n": "?"}], [{**public, "d": "invalid"}]):
        try:
            key_count(json.dumps({"keys": invalid}).encode())
        except Exception:
            continue
        raise AssertionError("Принят некорректный набор JWKS")
    print("PASS Штатный импорт ключей Gateway и отказы на некорректных данных")


if __name__ == "__main__":
    check()
