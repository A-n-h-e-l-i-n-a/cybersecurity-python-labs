"""Завдання 2, варіант 7: аналізатор активності користувачів."""

import csv
import ipaddress
import json
import logging
import re
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

NIGHT_START_HOUR = 22
NIGHT_END_HOUR = 6
CRITICAL_PATTERN = (
    r"confidential|secret|finance|payroll|salary|admin|backup|export"
    r"|shadow|(?<![a-z])hr(?![a-z])"
)
COLUMN_ALIASES = {
    "timestamp": ("timestamp", "datetime", "time"),
    "user_id": ("userid", "user", "username"),
    "action": ("action",),
    "resource": ("resource",),
    "ip": ("ip", "ipaddress", "sourceip"),
}
DATE_FORMATS = ("%d.%m.%Y %H:%M:%S", "%d/%m/%Y %H:%M:%S")

logger = logging.getLogger("lab02")
alert_logger = logging.getLogger("lab02.alerts")


@dataclass(frozen=True)
class Event:
    """Одна дія користувача."""

    timestamp: datetime
    user_id: str
    action: str
    resource: str
    ip: str


def setup_logging(log_file: Path) -> None:
    """Хід роботи виводиться в консоль і файл, тривоги - у файл."""
    log_file.parent.mkdir(parents=True, exist_ok=True)
    file_handler = logging.FileHandler(log_file, encoding="utf-8")
    file_handler.setFormatter(
        logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
    )
    console = logging.StreamHandler()
    console.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))
    close_logging()
    logger.setLevel(logging.INFO)
    logger.addHandler(console)
    logger.addHandler(file_handler)
    alert_logger.addHandler(file_handler)
    alert_logger.propagate = False


def close_logging() -> None:
    """Закриває обробники логування."""
    for log in (logger, alert_logger):
        for handler in log.handlers[:]:
            log.removeHandler(handler)
            handler.close()


def parse_timestamp(text: str) -> datetime:
    """Перетворює рядок на datetime."""
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        for date_format in DATE_FORMATS:
            try:
                parsed = datetime.strptime(text, date_format).replace(
                    tzinfo=UTC
                )
                return parsed.replace(tzinfo=None)
            except ValueError:
                continue
        raise ValueError(f"невідомий формат дати: {text!r}") from None
    if moment.tzinfo is not None:
        moment = moment.astimezone(UTC).replace(tzinfo=None)
    return moment


def find_columns(header: list[str]) -> dict[str, str]:
    """Зіставляє назви стовпців файлу з полями Event."""
    normalized = {re.sub(r"[\s_-]", "", name).lower(): name for name in header}
    columns = {}
    for field, aliases in COLUMN_ALIASES.items():
        for alias in aliases:
            if alias in normalized:
                columns[field] = normalized[alias]
                break
        else:
            raise ValueError(f"У CSV немає стовпця для поля {field!r}")
    return columns


def read_events(path: Path) -> tuple[list[Event], int]:
    """Читає CSV і повертає події та кількість пропущених рядків."""
    events = []
    skipped = 0
    with path.open("r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        columns = find_columns(list(reader.fieldnames or []))
        for row in reader:
            try:
                values = {
                    field: (row[name] or "").strip()
                    for field, name in columns.items()
                }
                if not all(values.values()):
                    raise ValueError("є порожні поля")
                ipaddress.ip_address(values["ip"])
                values["timestamp"] = parse_timestamp(values["timestamp"])
                events.append(Event(**values))
            except ValueError as error:
                skipped += 1
                logger.warning(
                    "Рядок %d пропущено: %s", reader.line_num, error
                )
    return events, skipped


def is_off_hours(moment: datetime) -> bool:
    """Ніч (22:00-06:00) або вихідний день."""
    night = moment.hour >= NIGHT_START_HOUR or moment.hour < NIGHT_END_HOUR
    return night or moment.weekday() >= 5


def group_by_user(events: list[Event]) -> dict[str, list[Event]]:
    """Групує події за користувачами в хронологічному порядку."""
    groups = defaultdict(list)
    for event in sorted(events, key=lambda item: item.timestamp):
        groups[event.user_id].append(event)
    return dict(groups)


def find_mass_requests(
    groups: dict[str, list[Event]],
    critical: re.Pattern,
    threshold: int,
    window_sec: int,
) -> list[dict]:
    """Шукає понад threshold запитів до критичних ресурсів за вікно."""
    anomalies = []
    window = timedelta(seconds=window_sec)
    for user_id, user_events in groups.items():
        recent: deque[Event] = deque()
        peak: list[Event] = []
        for event in user_events:
            if not critical.search(event.resource):
                continue
            recent.append(event)
            while event.timestamp - recent[0].timestamp >= window:
                recent.popleft()
            if len(recent) > len(peak):
                peak = list(recent)
        if len(peak) > threshold:
            anomalies.append(
                {
                    "user_id": user_id,
                    "requests": len(peak),
                    "window_start": peak[0].timestamp.isoformat(),
                    "window_end": peak[-1].timestamp.isoformat(),
                    "resources": sorted({e.resource for e in peak}),
                    "ips": sorted({e.ip for e in peak}),
                }
            )
    return anomalies


def event_to_dict(event: Event) -> dict:
    """Готує подію для запису в JSON."""
    data = asdict(event)
    data["timestamp"] = event.timestamp.isoformat()
    return data


def print_off_hours(events: list[Event]) -> None:
    """Виводить позаробочу активність, згруповану за користувачами."""
    print("\n=== Off-Hours Activity Alerts (22:00 - 06:00 / Weekends) ===")
    if not events:
        print("Не виявлено")
    for user_id, user_events in group_by_user(events).items():
        first = user_events[0]
        resources = ", ".join(sorted({e.resource for e in user_events}))
        print(
            f"[ALERT] User '{user_id}': {len(user_events)} action(s), "
            f"first {first.timestamp:%A %Y-%m-%d %H:%M:%S} from {first.ip} "
            f"(Resources: {resources})"
        )
        alert_logger.warning(
            "Позаробоча активність: %s, дій: %d", user_id, len(user_events)
        )


def print_mass(anomalies: list[dict], threshold: int, window_sec: int) -> None:
    """Виводить масові запити."""
    print(f"\n=== Mass Request Anomalies (>{threshold} in {window_sec} s) ===")
    if not anomalies:
        print("Не виявлено")
    for item in anomalies:
        print(
            f"[ALERT] User '{item['user_id']}' made {item['requests']} "
            f"requests to {', '.join(item['resources'])} "
            f"starting {item['window_start']}"
        )
        alert_logger.warning(
            "Масові запити: %s, кількість: %d",
            item["user_id"],
            item["requests"],
        )


def analyze(
    activity_log: Path,
    out_report: Path,
    log_file: Path,
    after_hours: bool,
    threshold: int,
    window_sec: int,
) -> int:
    """Виконує аналіз. Повертає 0 (успіх) або 1 (помилка)."""
    paths = {activity_log.resolve(), out_report.resolve(), log_file.resolve()}
    if len(paths) < 3:
        print("[ERROR] Вхідний файл, звіт і лог мають бути різними файлами")
        return 1
    try:
        setup_logging(log_file)
        logger.info("Reading user activity log %s...", activity_log)
        events, skipped = read_events(activity_log)
        logger.info(
            "Total records processed: %d (skipped: %d).", len(events), skipped
        )
        groups = group_by_user(events)
        off_hours = (
            [e for e in events if is_off_hours(e.timestamp)]
            if after_hours
            else []
        )
        critical = re.compile(CRITICAL_PATTERN, re.IGNORECASE)
        mass = find_mass_requests(groups, critical, threshold, window_sec)

        if after_hours:
            print_off_hours(off_hours)
        print_mass(mass, threshold, window_sec)

        report = {
            "source": activity_log.name,
            "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "total_records": len(events),
            "skipped_records": skipped,
            "actions_per_user": {u: len(items) for u, items in groups.items()},
            "after_hours_enabled": after_hours,
            "off_hours_events": [event_to_dict(e) for e in off_hours],
            "mass_request_anomalies": mass,
        }
        out_report.parent.mkdir(parents=True, exist_ok=True)
        with out_report.open("w", encoding="utf-8") as file:
            json.dump(report, file, ensure_ascii=False, indent=4)
        print()
        logger.info("Anomalous activity report written to %s", out_report)
        return 0
    except (OSError, UnicodeDecodeError, csv.Error, ValueError) as error:
        logger.error("Аналіз не виконано: %s", error)
        return 1
    finally:
        close_logging()
