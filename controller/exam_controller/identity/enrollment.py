"""Регистрация клиентов и выдача ключей агента Wazuh."""

from http.client import HTTPException
from http.client import HTTPSConnection
from http import HTTPStatus
from tempfile import NamedTemporaryFile
from pathlib import Path
import base64
from contextlib import closing
from datetime import datetime
import json
import os
import secrets
import ssl
import stat
from datetime import timezone
from urllib.parse import urlencode
from urllib.parse import urlsplit
from uuid import uuid4
from exam_controller.contracts import clock
from exam_controller.contracts.constants import (
    BEARER,
    ENROLLMENT_KEY,
    IDENTIFIER,
    MAX_ENROLLMENT_RECEIPT,
    POLL_PATH,
    WAZUH_AGENT_ID,
    WAZUH_API_TOKEN,
)
from exam_controller.devices.registry import (
    assign_locked,
    authenticated_device,
    current_assignment,
    device_row,
    register,
    token_digest,
)
from exam_controller.contracts.validation import iso_utc, unique_keys, valid_code
from exam_controller.persistence.database import locked_private_directory


def new_enrollment_device(db, device):
    current = current_assignment(db, device["device_id"])
    return device["last_seen"] is None and current == {
        "revision": 1,
        "mode": "normal",
        "examId": None,
    }


def enrollment_receipt(path, db):
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags), "rb") as source:
        metadata = os.fstat(source.fileno())
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_mode & 0o077
            or metadata.st_uid != os.geteuid()
        ):
            raise ValueError(
                "Файл регистрации должен принадлежать контроллеру и иметь права 0600"
            )
        contents = source.read(MAX_ENROLLMENT_RECEIPT + 1)
    try:
        if len(contents) > MAX_ENROLLMENT_RECEIPT:
            raise ValueError
        receipt = json.loads(contents, object_pairs_hook=unique_keys)
        if not isinstance(receipt, dict) or receipt.keys() != {
            "network",
            "registration",
            "wazuhKey",
        }:
            raise ValueError
        network = receipt["network"]
        reg = receipt["registration"]
        if not isinstance(reg, dict) or reg.keys() != {"url", "deviceId", "token"}:
            raise ValueError
        if (
            not valid_code(IDENTIFIER, reg["deviceId"])
            or not isinstance(reg["token"], str)
            or not valid_code(BEARER, f"Bearer {reg['token']}")
        ):
            raise ValueError
        url = urlsplit(reg["url"])
        if (
            url.scheme != "https"
            or url.path != POLL_PATH
            or url.query
            or url.fragment
            or url.username is not None
            or not url.hostname
            or network["ControllerEndpoint"]
            != {"IP": url.hostname, "Port": url.port or 443}
            or network["WazuhEndpoint"]["Port"] != 1514
            or not ENROLLMENT_KEY.fullmatch(
                base64.b64decode(receipt["wazuhKey"], validate=True)
            )
        ):
            raise ValueError
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise ValueError("Недопустимый формат серверного файла регистрации") from None
    device = authenticated_device(db, reg["deviceId"], reg["token"])
    if not new_enrollment_device(db, device):
        raise ValueError(
            "Для окна регистрации требуется новый ПК в исходном обычном режиме"
        )
    return receipt


class EnrollmentSlot:
    def __init__(self, path):
        self.path = path
        self.state = path / "receipt.json"

    def locked(self):
        return locked_private_directory(self.path)

    def write(self, directory, state):
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=self.path, delete=False
        ) as stream:
            staging = Path(stream.name)
            try:
                json.dump(state, stream, separators=(",", ":"))
                stream.flush()
                os.fsync(stream.fileno())
                staging.replace(self.state)
                os.fsync(directory)
            finally:
                staging.unlink(missing_ok=True)

    def arm(self, receipts, expires, *, replace_unclaimed=False):
        devices = {receipt["registration"]["deviceId"] for receipt in receipts}
        if not devices or len(devices) != len(receipts):
            raise ValueError("Для каждого места нужна отдельная регистрация ПК")
        expires = iso_utc(expires.astimezone(timezone.utc))
        if expires <= iso_utc(clock.utc_now()):
            raise ValueError("Срок регистрации уже истёк")
        self.path.mkdir(mode=0o700, exist_ok=True)
        with self.locked() as directory:
            if self.state.exists():
                previous = self.read()
                if previous["expiresUtc"] > iso_utc(clock.utc_now()) and (
                    not replace_unclaimed
                    or any(place["claimDigest"] for place in previous["places"])
                ):
                    raise ValueError(
                        "Окно регистрации уже открыто. Закройте его перед заменой мест"
                    )
            self.write(
                directory,
                {
                    "expiresUtc": expires,
                    "places": [
                        {"claimDigest": None, "receipt": receipt}
                        for receipt in receipts
                    ],
                },
            )

    def read(self):
        state = json.loads(self.state.read_text(encoding="utf-8"))
        if "places" not in state:
            state["places"] = [
                {
                    "claimDigest": state.pop("claimDigest"),
                    "receipt": state.pop("receipt"),
                }
            ]
        state["expiresUtc"] = iso_utc(
            datetime.fromisoformat(state["expiresUtc"]).astimezone(timezone.utc)
        )
        return state

    def disarm(self):
        if not self.path.exists():
            return
        with self.locked() as directory:
            self.state.unlink(missing_ok=True)
            os.fsync(directory)

    def claim(self, claim, db):
        try:
            with self.locked() as directory:
                state = self.read()
                if state["expiresUtc"] <= iso_utc(clock.utc_now()):
                    self.state.unlink()
                    os.fsync(directory)
                    return HTTPStatus.GONE, {"error": "enrollment-expired"}
                digest = token_digest(claim).hex()
                claimed = next(
                    (
                        place
                        for place in state["places"]
                        if place["claimDigest"]
                        and secrets.compare_digest(place["claimDigest"], digest)
                    ),
                    None,
                )
                place = claimed or next(
                    (
                        place
                        for place in state["places"]
                        if place["claimDigest"] is None
                    ),
                    None,
                )
                if place is None:
                    return HTTPStatus.CONFLICT, {"error": "enrollment-already-claimed"}
                registration = place["receipt"]["registration"]
                device = authenticated_device(
                    db, registration["deviceId"], registration["token"]
                )
                if claimed is None:
                    if not new_enrollment_device(db, device):
                        return HTTPStatus.GONE, {"error": "enrollment-unavailable"}
                    place["claimDigest"] = digest
                    self.write(directory, state)
                return HTTPStatus.OK, place["receipt"]
        except FileNotFoundError:
            return HTTPStatus.NOT_FOUND, {"error": "enrollment-closed"}


class WazuhEnrollmentError(Exception):
    pass


class WazuhEnrollment:
    def __init__(self, config):
        url = urlsplit(config["url"])
        if (
            url.scheme != "https"
            or url.path not in ("", "/")
            or not url.hostname
            or url.username is not None
            or url.query
            or url.fragment
            or url.port == 0
            or not config["username"]
            or ":" in config["username"]
            or not config["password"]
        ):
            raise ValueError
        self.host = url.hostname
        self.port = url.port or 443
        self.context = ssl.create_default_context(cafile=config["caFile"])
        credentials = f"{config['username']}:{config['password']}".encode("utf-8")
        self.authorization = "Basic " + base64.b64encode(credentials).decode("ascii")

    def request(self, method, path, authorization, payload=None):
        headers = {"Authorization": authorization, "Accept": "application/json"}
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload).encode("utf-8")
        try:
            with closing(
                HTTPSConnection(self.host, self.port, timeout=2, context=self.context)
            ) as connection:
                connection.request(method, path, body=body, headers=headers)
                response = connection.getresponse()
                if response.status != HTTPStatus.OK:
                    raise WazuhEnrollmentError
                response = json.loads(response.read(65536))
                if response["error"] != 0:
                    raise WazuhEnrollmentError
                return response["data"]
        except (
            OSError,
            HTTPException,
            ValueError,
            KeyError,
            TypeError,
            RecursionError,
        ):
            raise WazuhEnrollmentError from None

    def authorize(self):
        result = self.request("POST", "/security/user/authenticate", self.authorization)
        token = result.get("token") if isinstance(result, dict) else None
        if not valid_code(WAZUH_API_TOKEN, token):
            raise WazuhEnrollmentError
        return "Bearer " + token

    def find_agent(self, authorization, name):
        query = urlencode({"name": name, "select": "id,name", "limit": 2})
        result = self.request("GET", f"/agents?{query}", authorization)
        agents = result.get("affected_items") if isinstance(result, dict) else None
        if agents == []:
            return None
        if (
            not isinstance(agents, list)
            or len(agents) != 1
            or not isinstance(agents[0], dict)
            or agents[0].get("name") != name
            or not valid_code(WAZUH_AGENT_ID, agents[0].get("id"))
        ):
            raise WazuhEnrollmentError
        return agents[0]["id"]

    def get_or_create(self, name):
        authorization = self.authorize()
        agent_id = self.find_agent(authorization, name)
        if agent_id is None:
            agent = self.request(
                "POST", "/agents", authorization, {"name": name, "ip": "any"}
            )
        else:
            result = self.request("GET", f"/agents/{agent_id}/key", authorization)
            items = result.get("affected_items") if isinstance(result, dict) else None
            if not isinstance(items, list) or len(items) != 1:
                raise WazuhEnrollmentError
            agent = items[0]
        key = agent.get("key") if isinstance(agent, dict) else None
        try:
            decoded = base64.b64decode(key, validate=True)
            if not ENROLLMENT_KEY.fullmatch(decoded):
                raise ValueError
            key_id, key_name, ip, _ = decoded.decode("ascii").split()
            if (
                not valid_code(WAZUH_AGENT_ID, key_id)
                or key_id != agent.get("id")
                or key_name != name
                or ip.lower() != "any"
                or (agent_id is not None and agent_id != key_id)
            ):
                raise ValueError
        except (ValueError, TypeError):
            raise WazuhEnrollmentError from None
        return key

    def revoke(self, name):
        authorization = self.authorize()
        agent_id = self.find_agent(authorization, name)
        if agent_id is None:
            return
        query = urlencode(
            {
                "agents_list": agent_id,
                "status": "all",
                "older_than": "0s",
                "purge": "true",
            }
        )
        result = self.request("DELETE", f"/agents?{query}", authorization)
        if not isinstance(result, dict) or result.get("affected_items") != [agent_id]:
            raise WazuhEnrollmentError


class DiagnosticEnrollment:
    def __init__(self, state_path, controller_url, network, wazuh):
        self.path = state_path / "diagnostic-enrollment"
        self.path.mkdir(mode=0o700, exist_ok=True)
        self.controller_url = controller_url
        self.network = network
        self.wazuh = wazuh

    def claim(self, claim, db):
        digest = token_digest(claim)
        with locked_private_directory(self.path):
            row = db.execute(
                "SELECT * FROM diagnostic_claims WHERE claim_digest = ?", (digest,)
            ).fetchone()
            if row is not None and row["revoked"]:
                return HTTPStatus.GONE, {"error": "diagnostic-enrollment-revoked"}
            if row is not None and row["receipt"] is not None:
                receipt = json.loads(row["receipt"])
                registration = receipt["registration"]
                authenticated_device(
                    db, registration["deviceId"], registration["token"]
                )
                return HTTPStatus.OK, receipt

            if row is None:
                device_id = f"diag-{uuid4().hex}"
                # Сохраняем имя до вызова Wazuh, чтобы после обрыва найти уже выданный ключ.
                with db:
                    db.execute(
                        "INSERT INTO diagnostic_claims (claim_digest, device_id) VALUES (?, ?)",
                        (digest, device_id),
                    )
            else:
                device_id = row["device_id"]
            key = self.wazuh.get_or_create(device_id)
            with db:
                token = register(db, device_id)
                receipt = {
                    "network": self.network,
                    "registration": {
                        "url": self.controller_url,
                        "deviceId": device_id,
                        "token": token,
                    },
                    "wazuhKey": key,
                }
                db.execute(
                    "UPDATE diagnostic_claims SET receipt = ? WHERE claim_digest = ?",
                    (json.dumps(receipt), digest),
                )
            return HTTPStatus.OK, receipt

    def revoke(self, device_id, db):
        with locked_private_directory(self.path):
            with db:
                db.execute("BEGIN IMMEDIATE")
                row = db.execute(
                    "SELECT revoked FROM diagnostic_claims WHERE device_id = ?",
                    (device_id,),
                ).fetchone()
                if row is None:
                    raise ValueError("Тестовая регистрация не найдена")
                if not row["revoked"]:
                    if device_row(db, device_id) is not None:
                        assign_locked(db, device_id, None)
                        db.execute(
                            "UPDATE devices SET token_digest = ? WHERE device_id = ?",
                            (secrets.token_bytes(32), device_id),
                        )
                    db.execute(
                        "UPDATE diagnostic_claims SET receipt = NULL, revoked = 1 WHERE device_id = ?",
                        (device_id,),
                    )
            # Сбой менеджера не возвращает доступ к контроллеру. Повтор команды завершает отзыв Wazuh.
            self.wazuh.revoke(device_id)


def diagnostic_enrollment(path, state_path):
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags), "rb") as source:
        metadata = os.fstat(source.fileno())
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_mode & 0o077
            or metadata.st_uid != os.geteuid()
        ):
            raise ValueError(
                "Файл тестовой регистрации должен принадлежать контроллеру и иметь права 0600"
            )
        contents = source.read(MAX_ENROLLMENT_RECEIPT + 1)
    try:
        if len(contents) > MAX_ENROLLMENT_RECEIPT:
            raise ValueError
        config = json.loads(contents, object_pairs_hook=unique_keys)
        if not isinstance(config, dict) or config.keys() != {
            "controllerUrl",
            "network",
            "wazuhApi",
        }:
            raise ValueError
        url = urlsplit(config["controllerUrl"])
        network = config["network"]
        if (
            url.scheme != "https"
            or url.path != POLL_PATH
            or url.query
            or url.fragment
            or not url.hostname
            or url.username is not None
            or url.port == 0
            or network["ControllerEndpoint"]
            != {"IP": url.hostname, "Port": url.port or 443}
            or network["WazuhEndpoint"]["Port"] != 1514
        ):
            raise ValueError
        wazuh = config["wazuhApi"]
        if not isinstance(wazuh, dict) or wazuh.keys() != {
            "url",
            "caFile",
            "username",
            "password",
        }:
            raise ValueError
        if (
            not all(isinstance(value, str) and value for value in wazuh.values())
            or not Path(wazuh["caFile"]).is_absolute()
        ):
            raise ValueError
        wazuh = WazuhEnrollment(wazuh)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise ValueError(
            "Недопустимая конфигурация тестовой регистрации или сертификата Wazuh API"
        ) from None
    return DiagnosticEnrollment(state_path, config["controllerUrl"], network, wazuh)
