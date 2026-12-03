"""Точка входу ЛР №2: команди demo та analyze."""

import argparse
import secrets
import sys
from datetime import timedelta
from pathlib import Path

from labs.lab02 import task2
from labs.lab02.task1 import (
    SESSION_TIMEOUT_SEC,
    Admin,
    User,
    UserAccount,
)
from shared.student import STUDENT_NAME, VARIANT_NUMBER

DATA_DIR = Path(__file__).parent / "data"


def run_demo() -> int:
    """Демонстрація класів Завдання 1."""
    print(f"{STUDENT_NAME}, варіант {VARIANT_NUMBER}")
    password = secrets.token_urlsafe(16)
    user = User("anhelina", "anhelina_d@example.com", password)
    account = UserAccount(user)
    print("\n1. Користувач:", account["user"])

    print("\n2. Вхід у систему")
    ok = account.login("anhelina", password, "192.168.1.10")
    print("Правильний пароль:", ok)
    ok = account.login("anhelina", password + "x", "192.168.1.10")
    print("Неправильний пароль:", ok)
    print("Автентифікований:", account.is_authenticated())

    print("\n3. Зміна email із валідацією")
    user.email = "demura_a@lpnu.ua"
    print("Новий email:", user.email)
    try:
        user.email = "1bad@mail"
    except ValueError as error:
        print("Помилка:", error)

    print("\n4. Права адміністратора")
    admin = Admin("root_admin", "root_admin@example.com", password)
    admin.grant_permission("read_logs")
    admin.grant_permission("block_user")
    print(admin)
    admin.revoke_permission("block_user")
    print("Має block_user:", admin.has_permission("block_user"))
    print(admin)

    print("\n5. Завершення сеансу за таймаутом")
    idle = timedelta(seconds=SESSION_TIMEOUT_SEC + 1)
    account["session"].last_activity -= idle
    print("Автентифікований після 901 с:", account.is_authenticated())

    print("\n6. Повторний вхід і вихід")
    account.login("anhelina", password, "192.168.1.10")
    print("До виходу:", account.is_authenticated())
    account.logout()
    print("Після виходу:", account.is_authenticated())

    print("\n7. Спеціальні методи та вимкнення запису")
    try:
        account["password"]
    except KeyError as error:
        print("KeyError:", error)
    try:
        account["user"] = "not a user"
    except TypeError as error:
        print("TypeError:", error)
    user.deactivate()
    print(
        "Вхід вимкненого користувача:",
        account.login("anhelina", password, "192.168.1.10"),
    )

    print("\n8. Журнал аудиту")
    account["audit_log"].show_all()
    return 0


def positive_int(text: str) -> int:
    """Тип argparse: ціле число, більше за нуль."""
    value = int(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("число має бути додатним")
    return value


def build_parser() -> argparse.ArgumentParser:
    """Описує команди та аргументи командного рядка."""
    parser = argparse.ArgumentParser(prog="python -m labs.lab02.main")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("demo", help="демонстрація ООП (Завдання 1)")

    analyze = commands.add_parser("analyze", help="аналіз CSV (Завдання 2)")
    analyze.add_argument("--activity-log", type=Path, required=True)
    analyze.add_argument("--after-hours", action="store_true")
    analyze.add_argument(
        "--out-report",
        type=Path,
        default=DATA_DIR / "off_hours_audit.json",
    )
    analyze.add_argument(
        "--log-file", type=Path, default=DATA_DIR / "activity_audit.log"
    )
    analyze.add_argument("--threshold", type=positive_int, default=10)
    analyze.add_argument("--window-sec", type=positive_int, default=3600)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Запускає вибрану команду."""
    args = build_parser().parse_args(argv)
    if args.command == "demo":
        return run_demo()
    return task2.analyze(
        args.activity_log,
        args.out_report,
        args.log_file,
        args.after_hours,
        args.threshold,
        args.window_sec,
    )


if __name__ == "__main__":
    sys.exit(main())
