# Лабораторна робота №2

Варіант 7: аналізатор журналів активності користувачів.

## Встановлення (з кореня репозиторію)

    python -m venv .venv
    .venv\Scripts\Activate.ps1
    pip install -r requirements.txt

## Вхідні дані

    labs/lab02/data/data_v07/activity.csv

CSV у кодуванні UTF-8 зі стовпцями Timestamp, UserID, Action, Resource, IP.

## Запуск

    python -m labs.lab02.main demo
    python -m labs.lab02.main analyze --activity-log labs/lab02/data/data_v07/activity.csv --after-hours --out-report labs/lab02/data/off_hours_audit.json --log-file labs/lab02/data/activity_audit.log

## Параметри analyze

| Параметр | Призначення | Типове значення |
|---|---|---|
| --activity-log | вхідний CSV (обов'язковий) | - |
| --after-hours | шукати дії вночі (22:00-06:00) і у вихідні | вимкнено |
| --out-report | JSON-звіт | data/off_hours_audit.json |
| --log-file | файл логу | data/activity_audit.log |
| --threshold | тривога, якщо запитів більше | 10 |
| --window-sec | довжина часового вікна, с | 3600 |

## Поведінка при помилках

- Немає файлу, немає потрібного стовпця, помилка читання чи запису:
  повідомлення [ERROR], код завершення 1.
- Рядок із порожнім полем, хибною датою чи IP: [WARNING], рядок пропущено.
- Неправильні аргументи: підказка argparse, код завершення 2.
- Час із часовим поясом переводиться в UTC; час без поясу береться як є.
