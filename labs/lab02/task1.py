"""Завдання 1: модель користувача та облікового запису."""

import hashlib
import hmac
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import ClassVar

PBKDF2_ITERATIONS = 600_000
SALT_SIZE = 16
SESSION_TIMEOUT_SEC = 900
EMAIL_PATTERN = re.compile(
    r"[A-Za-z][A-Za-z0-9_]{2,63}@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}"
)


class User:
    """Користувач системи."""

    def __init__(
        self,
        username: str,
        email: str,
        password: str,
        role: str = "user",
        active: bool = True,
    ):
        self.username = username
        self.email = email
        self.role = role
        self.active = active
        self.set_password(password)

    @property
    def email(self) -> str:
        """Повертає email."""
        return self._email

    @email.setter
    def email(self, value: str) -> None:
        """Записує email лише після перевірки формату."""
        if not isinstance(value, str) or not EMAIL_PATTERN.fullmatch(value):
            raise ValueError(f"Некоректний email: {value!r}")
        self._email = value

    def set_password(self, password: str) -> None:
        """Зберігає не пароль, а його хеш і випадкову сіль."""
        if not isinstance(password, str) or not password:
            raise ValueError("Пароль має бути непорожнім рядком")
        self.__password_salt = os.urandom(SALT_SIZE)
        self.__password_hash = self.__derive(password, self.__password_salt)

    def check_password(self, password: str) -> bool:
        """Перевіряє пароль."""
        if not isinstance(password, str):
            return False
        candidate = self.__derive(password, self.__password_salt)
        return hmac.compare_digest(candidate, self.__password_hash)

    @staticmethod
    def __derive(password: str, salt: bytes) -> bytes:
        """Обчислює PBKDF2-HMAC-SHA256."""
        return hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
        )

    def deactivate(self) -> None:
        """Вимикає обліковий запис."""
        self.active = False

    def __str__(self) -> str:
        status = "активний" if self.active else "вимкнений"
        return f"{self.username} <{self.email}>, роль: {self.role}, {status}"


class Admin(User):
    """Адміністратор: користувач із набором дозволів."""

    def __init__(
        self,
        username: str,
        email: str,
        password: str,
        permissions: set[str] | None = None,
        active: bool = True,
    ):
        super().__init__(username, email, password, "admin", active)
        self.permissions = set(permissions or ())

    def grant_permission(self, permission: str) -> None:
        """Додає дозвіл."""
        self.permissions.add(permission)

    def revoke_permission(self, permission: str) -> None:
        """Забирає дозвіл (відсутній дозвіл не є помилкою)."""
        self.permissions.discard(permission)

    def has_permission(self, permission: str) -> bool:
        """Чи є дозвіл."""
        return permission in self.permissions

    def __str__(self) -> str:
        rights = ", ".join(sorted(self.permissions)) or "немає"
        return f"{super().__str__()}, дозволи: {rights}"


class Session:
    """Сеанс роботи користувача."""

    def __init__(self, ip: str):
        now = datetime.now(UTC)
        self.ip = ip
        self.login_time = now
        self.last_activity = now

    def touch(self) -> None:
        """Оновлює час останньої активності."""
        self.last_activity = datetime.now(UTC)

    def is_active(self, timeout_sec: int) -> bool:
        """Чи не минув таймаут бездіяльності."""
        if timeout_sec <= 0:
            raise ValueError("timeout_sec має бути додатним")
        idle = datetime.now(UTC) - self.last_activity
        return idle < timedelta(seconds=timeout_sec)


@dataclass(frozen=True)
class AuditRecord:
    """Один запис журналу аудиту."""

    timestamp: datetime
    username: str
    action: str


class AuditLog:
    """Журнал аудиту."""

    def __init__(self):
        self.records: list[AuditRecord] = []

    def add_log(self, username: str, action: str) -> None:
        """Додає запис із поточним часом UTC."""
        self.records.append(AuditRecord(datetime.now(UTC), username, action))

    def show_all(self) -> None:
        """Виводить усі записи."""
        for record in self.records:
            moment = record.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")
            print(f"{moment} | {record.username:<10} | {record.action}")


class UserAccount:
    """Обліковий запис: об'єднує User, Session та AuditLog."""

    _KEY_TYPES: ClassVar[dict] = {
        "user": User,
        "session": (Session, type(None)),
        "audit_log": AuditLog,
    }

    def __init__(self, user: User, audit_log: AuditLog | None = None):
        self.user = user
        self.session: Session | None = None
        self.audit_log = AuditLog() if audit_log is None else audit_log

    def login(self, username: str, password: str, ip: str) -> bool:
        """Вхід: сеанс створюється лише після успішної перевірки."""
        allowed = (
            username == self.user.username
            and self.user.active
            and self.user.check_password(password)
        )
        if not allowed:
            self.audit_log.add_log(username, "login_failure")
            return False
        self.session = Session(ip)
        self.session.touch()
        self.audit_log.add_log(username, "login_success")
        return True

    def is_authenticated(self) -> bool:
        """Перевіряє сеанс, не подовжуючи його."""
        return (
            self.user.active
            and self.session is not None
            and self.session.is_active(SESSION_TIMEOUT_SEC)
        )

    def logout(self) -> None:
        """Завершує сеанс і фіксує це в аудиті."""
        if self.session is None:
            return
        self.session = None
        self.audit_log.add_log(self.user.username, "logout")

    def __getitem__(self, key: str):
        if key not in self._KEY_TYPES:
            raise KeyError(key)
        return getattr(self, key)

    def __setitem__(self, key: str, value) -> None:
        if key not in self._KEY_TYPES:
            raise KeyError(key)
        if not isinstance(value, self._KEY_TYPES[key]):
            raise TypeError(f"Неправильний тип для ключа {key!r}")
        if key == "user" and value is not self.user:
            # Сеанс попереднього користувача не можна передавати новому
            self.session = None
        setattr(self, key, value)
