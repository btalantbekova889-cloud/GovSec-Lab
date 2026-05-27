# GovSec Lab (учебная локальная лаборатория)

Локальный учебный мини-сервер «государственного ведомства» для хранения служебных документов.

## Запуск

1. Установите зависимости:
   ```bash
   pip install -r requirements.txt
   ```
2. Запустите сервер:
   ```bash
   python app.py
   ```
3. Откройте: `http://127.0.0.1:5000`

## Тестовые аккаунты (seed-данные)

- `admin` / `admin123` (роль `admin`)
- `officer` / `officer123` (роль `officer`)
- `user` / `user123` (роль `user`)

## Учебные уязвимости (намеренно)

Проект намеренно сделан уязвимым (для обучения), включая:
- SQL Injection
- plaintext passwords
- IDOR
- Stored XSS
- unsafe file upload
- broken authorization

Подробности, где именно в коде уязвимости и как их демонстрировать — в `REPORT.md`.

