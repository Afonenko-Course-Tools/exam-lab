"""Параметры командной строки и сборка компонентов сервера."""

from pathlib import Path
import argparse
from contextlib import closing
import json
from contextlib import nullcontext
import os
import pwd
import re
import sys
from exam_controller.transport.teacher_socket import serve_teacher
import sqlite3
from datetime import timedelta
from exam_controller.contracts import clock
from exam_controller.identity.certificates import (
    GuestCertificateIssuer,
    bind_lti_certificate,
    revoke_lti_certificate,
)
from exam_controller.contracts.constants import (
    DIAGNOSTIC_DEVICE_ID,
    FILE_TRACE_EXAM_PREFIX,
    IDENTIFIER,
    MAX_REVISION,
    READINESS_TIMEOUT,
    RECOVERY_KEY_ID,
    VERSION,
    SELECTED_SCOPE,
)
from exam_controller.devices.registry import assign, register
from exam_controller.identity.enrollment import (
    EnrollmentSlot,
    WazuhEnrollmentError,
    diagnostic_enrollment,
    enrollment_receipt,
)
from exam_controller.transport.http import ControllerHTTPServer, PollHandler
from exam_controller.contracts.validation import iso_utc, valid_code, valid_utc
from exam_controller.devices.readiness import confirm_guest, status
from exam_controller.persistence.schema import (
    CAMPAIGN_SCHEMA,
    DIAGNOSTIC_ENROLLMENT_SCHEMA,
    READINESS_SCHEMA,
    SCHEMA,
)
from exam_controller.persistence.database import (
    connect,
    migrate_assignment_history,
    migrate_exam_windows,
    private_db_path,
    read_private_hex_token,
    read_teacher_proxy_token,
)
from exam_controller.application.teacher import teacher_dispatch
from exam_controller.artifacts.uploads import DiagnosticStore, FileTraceStore, WprSummaryStore
from exam_controller.presentation.readiness import readiness_table


def compatible_installation(value, version):
    if not value or not version or not re.fullmatch(r"[a-f0-9]{40}:[a-f0-9]{40}", value):
        raise ValueError("Для совместимости нужны две полные ревизии в виде ТЕКУЩАЯ:ДОПУСТИМАЯ и --teacher-version")
    target, compatible = value.split(":")
    if target != version:
        print("Совместимость установок отключена. Изменилась версия контроллера.", file=sys.stderr)
        return None
    return (target, compatible)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(
        description="Контроллер локального стенда exam-lab"
    )
    parser.add_argument("--db", required=True, type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    serve_cmd = commands.add_parser("serve", help="Запустить HTTP за локальным Nginx")
    serve_cmd.add_argument("--port", default=21651, type=int, metavar="PORT")
    serve_cmd.add_argument("--teacher-proxy-token-file", type=Path, metavar="PATH")
    serve_cmd.add_argument("--lti-binding-token-file", type=Path, metavar="PATH")
    serve_cmd.add_argument(
        "--lti-issuer-directory",
        type=Path,
        metavar="PATH",
        help="Защищённый каталог выделенного удостоверяющего центра Guest",
    )
    serve_cmd.add_argument(
        "--automatic-lti-exam",
        action="append",
        default=[],
        metavar="EXAM_ID",
        help="Требовать подтверждённое имя LTI для указанного экзамена",
    )
    serve_cmd.add_argument("--diagnostic-enrollment-config", type=Path, metavar="PATH")
    serve_cmd.add_argument(
        "--recovery-key-id",
        metavar="SHA256",
        help="Принимать квитанции только для этого SHA-256 DER открытого ключа восстановления",
    )
    serve_cmd.add_argument("--teacher-socket", type=Path, metavar="PATH")
    serve_cmd.add_argument("--teacher-version", metavar="VERSION")
    serve_cmd.add_argument(
        "--compatible-installation", metavar="CURRENT:COMPATIBLE",
        help="Разрешить указанную совместимую установку только для текущей ревизии комплекта",
    )
    serve_cmd.add_argument("--owner-uid", type=int, metavar="UID")
    serve_cmd.add_argument(
        "--teacher-uid", type=int, action="append", default=[], metavar="UID"
    )
    for command in ("register", "rotate-token", "assign", "status", "confirm-guest"):
        commands.add_parser(command).add_argument("device_id")
    arm = commands.add_parser(
        "arm-enrollment", help="Открыть регистрацию подготовленных ПК"
    )
    arm.add_argument(
        "--receipt", required=True, action="append", type=Path, metavar="PATH"
    )
    arm.add_argument(
        "--minutes", type=int, default=20, choices=range(5, 61), metavar="MINUTES"
    )
    commands.add_parser(
        "close-enrollment", help="Закрыть окно регистрации и удалить временные данные"
    )
    revoke = commands.add_parser(
        "revoke-diagnostic-enrollment", help="Отозвать ключи тестового ПК"
    )
    revoke.add_argument("device_id")
    revoke.add_argument(
        "--diagnostic-enrollment-config", required=True, type=Path, metavar="PATH"
    )
    commands.add_parser("readiness", help="Показать готовность зарегистрированных ПК")
    roster = commands.add_parser(
        "clear-tui-roster", help="Показывать в TUI места с новой установкой"
    )
    roster.add_argument(
        "--restore", action="store_true", help="Снова показывать прежние места"
    )
    lti_certificate = commands.add_parser(
        "bind-lti-certificate", help="Закрепить сертификат за текущим пилотным Guest"
    )
    lti_certificate.add_argument("device_id")
    lti_certificate.add_argument("--exam-id", required=True)
    lti_certificate.add_argument("--cert-id", required=True)
    lti_certificate.add_argument("--revision", required=True, type=int)
    lti_certificate.add_argument("--boot-utc", required=True)
    lti_certificate.add_argument("--guest-session-id", required=True)
    lti_certificate.add_argument(
        "--minutes", type=int, default=15, choices=range(1, 31), metavar="MINUTES"
    )
    lti_revoke = commands.add_parser(
        "revoke-lti-certificate", help="Отозвать привязку сертификата LTI"
    )
    lti_revoke.add_argument("--cert-id", required=True)
    commands.choices["assign"].add_argument("mode", choices=("normal", "exam"))
    commands.choices["assign"].add_argument("--exam-id")
    commands.choices["status"].add_argument(
        "--stale-after", default=READINESS_TIMEOUT, type=int, metavar="SECONDS"
    )
    confirm = commands.choices["confirm-guest"]
    confirm.add_argument("--revision", required=True, type=int)
    confirm.add_argument("--boot-utc", required=True)
    confirm.add_argument("--guest-session-id", required=True)
    confirm.add_argument("--file-probe", required=True, action="store_true")
    confirm.add_argument("--project", required=True, action="store_true")
    confirm.add_argument("--wazuh", required=True, action="store_true")
    args = parser.parse_args()
    command = args.command
    compatibility = None
    if command == "serve" and args.compatible_installation is not None:
        try:
            compatibility = compatible_installation(args.compatible_installation, args.teacher_version)
        except ValueError as error:
            parser.error(str(error))
    if command == "serve" and not 1 <= args.port <= 65535:
        parser.error("Порт должен быть в диапазоне от 1 до 65535")
    if (
        command == "serve"
        and args.recovery_key_id is not None
        and not valid_code(RECOVERY_KEY_ID, args.recovery_key_id)
    ):
        parser.error(
            "Идентификатор ключа восстановления состоит из 64 строчных шестнадцатеричных цифр"
        )
    if command == "serve" and (
        bool(args.teacher_socket) != (args.owner_uid is not None)
        or (args.teacher_socket and not valid_code(VERSION, args.teacher_version))
        or (
            args.teacher_socket is None
            and (args.teacher_uid or args.teacher_version is not None)
        )
        or (
            args.teacher_socket
            and any(
                not 1 <= uid < 4_294_967_295
                for uid in (args.owner_uid, *args.teacher_uid)
            )
        )
    ):
        parser.error(
            "Для Unix-сокета TUI задайте версию комплекта, ненулевой UID владельца и, при необходимости, UID преподавателей"
        )
    if (
        command == "serve"
        and (args.automatic_lti_exam or args.lti_issuer_directory)
        and (
            not args.teacher_socket
            or not args.lti_binding_token_file
            or any(
                not valid_code(IDENTIFIER, exam_id)
                or exam_id.startswith((FILE_TRACE_EXAM_PREFIX, SELECTED_SCOPE))
                for exam_id in args.automatic_lti_exam
            )
        )
    ):
        parser.error(
            "Для автоматического LTI задайте допустимый экзамен, сокет TUI и файл токена LTI"
        )
    if hasattr(args, "device_id") and not valid_code(IDENTIFIER, args.device_id):
        parser.error("Недопустимый идентификатор устройства")
    if command == "revoke-diagnostic-enrollment" and not valid_code(
        DIAGNOSTIC_DEVICE_ID, args.device_id
    ):
        parser.error("Требуется идентификатор тестового устройства")
    if command == "assign" and (
        (args.mode == "exam" and not valid_code(IDENTIFIER, args.exam_id))
        or (args.exam_id and args.exam_id.startswith(SELECTED_SCOPE))
        or (args.mode == "normal" and args.exam_id is not None)
    ):
        parser.error(
            "Допустимый --exam-id требуется для exam; у normal идентификатора нет"
        )
    if command == "status" and args.stale_after < 1:
        parser.error("--stale-after должен быть больше нуля")
    if command == "confirm-guest" and (
        not 1 <= args.revision <= MAX_REVISION
        or not valid_utc(args.boot_utc)
        or not valid_code(IDENTIFIER, args.guest_session_id)
    ):
        parser.error(
            "Недопустимая ревизия, время загрузки или идентификатор сеанса Guest"
        )
    try:
        path = private_db_path(args.db)
        pilot_config = getattr(args, "diagnostic_enrollment_config", None)
        pilot = (
            diagnostic_enrollment(pilot_config, path.parent) if pilot_config else None
        )
        create = command == "register" or (command == "serve" and pilot is not None)
        with closing(connect(path, create=create)) as db, db:
            schema = SCHEMA if create else READINESS_SCHEMA + CAMPAIGN_SCHEMA
            db.executescript(
                schema + (DIAGNOSTIC_ENROLLMENT_SCHEMA if pilot is not None else "")
            )
            migrate_assignment_history(db)
            migrate_exam_windows(db)
            if command == "serve":
                db.execute("SELECT 1 FROM devices LIMIT 1")
            elif command in ("register", "rotate-token"):
                result = register(db, args.device_id, rotate=command == "rotate-token")
            elif command == "assign":
                result = assign(db, args.device_id, args.exam_id)
            elif command == "confirm-guest":
                result = confirm_guest(
                    db,
                    args.device_id,
                    args.revision,
                    args.boot_utc,
                    args.guest_session_id,
                )
            elif command == "bind-lti-certificate":
                target = {
                    "revision": args.revision,
                    "bootUtc": args.boot_utc,
                    "guestSessionId": args.guest_session_id,
                }
                bind_lti_certificate(
                    db,
                    args.cert_id,
                    args.exam_id,
                    args.device_id,
                    target,
                    minutes=args.minutes,
                )
                result = "Сертификат закреплён за текущим Guest"
            elif command == "revoke-lti-certificate":
                revoke_lti_certificate(db, args.cert_id)
                result = "Привязка сертификата LTI отозвана"
            elif command == "readiness":
                result = readiness_table(db)
            elif command == "clear-tui-roster":
                db.execute("BEGIN IMMEDIATE")
                if args.restore:
                    db.execute("DELETE FROM teacher_roster WHERE id = 1")
                    result = "Прежний список TUI восстановлен"
                else:
                    cutoff = iso_utc(clock.utc_now())
                    db.execute(
                        "INSERT OR REPLACE INTO teacher_roster VALUES (1, ?)", (cutoff,)
                    )
                    result = f"Список TUI очищен. Новые установки после {cutoff}"
            elif command == "revoke-diagnostic-enrollment":
                pilot.revoke(args.device_id, db)
                result = "Ключи тестового ПК отозваны"
            elif command in ("arm-enrollment", "close-enrollment"):
                slot = EnrollmentSlot(path.parent / "windows-enrollment")
                if command == "arm-enrollment":
                    receipts = [enrollment_receipt(path, db) for path in args.receipt]
                    slot.arm(
                        receipts, clock.utc_now() + timedelta(minutes=args.minutes)
                    )
                    result = f"Регистрация открыта. Подготовлено мест: {len(receipts)}"
                else:
                    slot.disarm()
                    result = "Окно регистрации закрыто"
            else:
                result = status(db, args.device_id, args.stale_after)
        if command == "serve":
            teacher_proxy_token = None
            if args.teacher_proxy_token_file:
                try:
                    teacher_proxy_token = read_teacher_proxy_token(
                        args.teacher_proxy_token_file
                    )
                except (OSError, ValueError):
                    # Ошибка настройки панели оставляет доступным опрос Windows.
                    pass
            lti_binding_token = None
            if args.lti_binding_token_file:
                lti_binding_token = read_private_hex_token(
                    args.lti_binding_token_file, "LTI"
                )
                if lti_binding_token == teacher_proxy_token:
                    raise ValueError("Для LTI требуется отдельный секрет")
            route_dir = path.parent / "routes" if args.lti_issuer_directory or args.automatic_lti_exam else None
            lti_issuer = (
                GuestCertificateIssuer(args.lti_issuer_directory)
                if args.lti_issuer_directory
                else None
            )
            teacher = nullcontext()
            if args.teacher_socket:
                try:
                    owner_name = pwd.getpwuid(args.owner_uid).pw_name
                except KeyError:
                    raise ValueError(
                        "Локальная учётная запись владельца TUI не найдена"
                    ) from None
                if not valid_code(IDENTIFIER, owner_name):
                    raise ValueError("Недопустимое имя учётной записи владельца TUI")
                teacher = serve_teacher(
                    args.teacher_socket,
                    (args.owner_uid, *args.teacher_uid),
                    lambda uid, request: teacher_dispatch(
                        path,
                        args.owner_uid,
                        args.teacher_version,
                        uid,
                        request,
                        automatic_lti_exams=args.automatic_lti_exam,
                        selected_lti=lti_issuer is not None, route_dir=route_dir,
                        compatibility=compatibility,
                    ),
                )
            with (
                ControllerHTTPServer(("127.0.0.1", args.port), PollHandler) as server,
                teacher,
            ):
                server.db_path = path
                server.route_dir = route_dir
                server.installation_compatibility = compatibility
                server.lti_binding_token = lti_binding_token
                server.lti_issuer = lti_issuer
                server.automatic_lti_exams = frozenset(args.automatic_lti_exam)
                server.diagnostic_enrollment = pilot
                server.recovery_key_id = args.recovery_key_id
                server.diagnostics_store = DiagnosticStore(path.parent / "diagnostics")
                server.file_trace_store = FileTraceStore(path.parent / "file-traces")
                server.wpr_summary_store = WprSummaryStore(path.parent / "wpr-summaries")
                server.teacher_proxy_token = teacher_proxy_token
                server.serve_forever()
        else:
            print(result if isinstance(result, str) else json.dumps(result, indent=2))
    except WazuhEnrollmentError:
        parser.exit(
            1,
            "Отзыв на контроллере сохранён. Повторите команду после восстановления Wazuh API.\n",
        )
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.exit(1, f"Ошибка контроллера: {error}\n")
    except KeyboardInterrupt:
        return
