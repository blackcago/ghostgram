# Kawasakigram Badges Bot & API (Node.js)

Telegram-бот + HTTP API на **Node.js** для выдачи бейджиков (**Создатель**, **Команда**, **Спонсор**) на аккаунты, каналы и группы в **Kawasakigram**.

## Запуск на хостинге (Render / Railway / VPS / Node.js панель)

1. Создай бота у [@BotFather](https://t.me/BotFather) и получи `BOT_TOKEN`.
2. Укажи на хостинге:
   - **Build Command:** `npm install`
   - **Start Command:** `npm start` (или `node index.js`)
   - **Переменные окружения:**
     - `BOT_TOKEN` — токен бота
     - `ADMIN_IDS` — твой Telegram ID
3. После запуска вставь выданный хостингом URL (например, `https://kawasakigram-bot.onrender.com`) в **Kawasakigram → Настройки → Kawasakigram → Настройки Kawasakigram → Сервер бейджей Kawasakigram**.

## Команды бота

- `/give <id> creator` — зелёная галочка **Создателя**
- `/give <id> team` — голубой щит **Команды**
- `/give <id> sponsor` — золотая звезда **Спонсора**
- `/give -1001234567890 creator 39E639 Официальный канал Kawasakigram` — бейдж на **канал** со своим цветом и текстом
- `/revoke <id>` — снять бейдж
- `/list` — список всех выданных бейджей
- **Перешли сообщение или пост из канала боту** — он сам покажет ID и готовые команды!
