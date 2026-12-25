# Kawasakigram Badges Bot & API

Telegram-бот + HTTP API для выдачи бейджиков (**Создатель**, **Команда**, **Спонсор**) на аккаунты, каналы и группы в **Kawasakigram**.

## Быстрый запуск на хостинге (Render / Railway / VPS)

1. Создай бота у [@BotFather](https://t.me/BotFather) и получи `BOT_TOKEN`.
2. Узнай свой Telegram ID (можно написать боту `/start` — он покажет твой ID).
3. Разверни этот проект на любом Python-хостинге (Render.com, Railway, Fly.io или VPS):
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `python bot_server.py`
   - **Переменные окружения:**
     - `BOT_TOKEN` — токен от `@BotFather`
     - `ADMIN_IDS` — твой числовой Telegram ID
4. После запуска хостинг выдаст адрес вида `https://kawasakigram-bot.onrender.com`.
5. Открой в **Kawasakigram** на iPhone:
   **Настройки → Kawasakigram → Настройки Kawasakigram → Сервер бейджей Kawasakigram** → вставь этот URL и нажми **Сохранить**.

## Команды бота

- `/give <id> creator` — выдать зелёную галочку **Создателя**
- `/give <id> team` — выдать голубой щит **Команды**
- `/give <id> sponsor` — выдать золотую звезду **Спонсора**
- `/give -1001234567890 creator 39E639 Официальный канал Kawasakigram` — выдать на **канал** со своим цветом и текстом
- `/revoke <id>` — снять бейдж
- `/list` — список всех выданных бейджей
- **Перешли боту сообщение или пост из канала** — бот сразу выдаст его точный ID и готовые команды!
