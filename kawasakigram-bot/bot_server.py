import asyncio
import hashlib
import json
import os
import re
import sqlite3
import time
from contextlib import asynccontextmanager
from typing import Optional

import uvicorn
from aiogram import Bot, Dispatcher, F
from aiogram.filters import Command
from aiogram.types import Message
from fastapi import FastAPI, Request, Response

# === Configuration ===
BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
ADMIN_IDS = {
    int(x.strip())
    for x in os.getenv("ADMIN_IDS", "").split(",")
    if x.strip().lstrip("-").isdigit()
}
DB_PATH = os.getenv("DB_PATH", "badges.db")
PORT = int(os.getenv("PORT", "8080"))

ROLE_MAP = {
    "creator": ("cr", "39E639", "Создатель Kawasakigram"),
    "создатель": ("cr", "39E639", "Создатель Kawasakigram"),
    "cr": ("cr", "39E639", "Создатель Kawasakigram"),
    "team": ("d", "0EA5E9", "Команда Kawasakigram"),
    "команда": ("d", "0EA5E9", "Команда Kawasakigram"),
    "d": ("d", "0EA5E9", "Команда Kawasakigram"),
    "sponsor": ("s", "F59E0B", "Спонсор Kawasakigram"),
    "спонсор": ("s", "F59E0B", "Спонсор Kawasakigram"),
    "s": ("s", "F59E0B", "Спонсор Kawasakigram"),
}

HEX_COLOR_RE = re.compile(r"^#?([0-9a-fA-F]{6})$")


# === Database ===
def init_db() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS badges (
                peer_key TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                color TEXT NOT NULL,
                text TEXT,
                updated_at INTEGER NOT NULL
            )
            """
        )
        conn.commit()


def normalize_peer_key(raw: str) -> Optional[str]:
    s = raw.strip()
    if s.startswith(("u:", "c:", "g:")):
        num = s[2:]
        return f"{s[:2]}{int(num)}" if num.isdigit() and int(num) > 0 else None
    if s.startswith("-100") and s[4:].isdigit() and int(s[4:]) > 0:
        return f"c:{int(s[4:])}"
    if s.startswith("-") and s[1:].isdigit() and int(s[1:]) > 0:
        return f"g:{int(s[1:])}"
    if s.isdigit() and int(s) > 0:
        return f"u:{int(s)}"
    return None


def upsert_badge(peer_key: str, kind: str, color: str, text: Optional[str]) -> None:
    now = int(time.time())
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            INSERT INTO badges (peer_key, kind, color, text, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(peer_key) DO UPDATE SET
                kind=excluded.kind,
                color=excluded.color,
                text=excluded.text,
                updated_at=excluded.updated_at
            """,
            (peer_key, kind, color.upper(), text, now),
        )
        conn.commit()


def delete_badge(peer_key: str) -> bool:
    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.execute("DELETE FROM badges WHERE peer_key = ?", (peer_key,))
        conn.commit()
        return cur.rowcount > 0


def list_badges():
    with sqlite3.connect(DB_PATH) as conn:
        return conn.execute(
            "SELECT peer_key, kind, color, text, updated_at FROM badges ORDER BY updated_at DESC"
        ).fetchall()


def build_table_json() -> bytes:
    rows = list_badges()
    b = {}
    max_ts = 0
    for peer_key, kind, color, text, updated_at in rows:
        entry = {"k": kind, "c": color}
        if text:
            entry["x"] = text
        b[peer_key] = entry
        if updated_at > max_ts:
            max_ts = updated_at
    payload = {
        "s": "tg",
        "v": max_ts or 1,
        "ts": max_ts or int(time.time()),
        "b": b,
        "img": {},
    }
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


# === Telegram Bot ===
dp = Dispatcher()


def is_admin(message: Message) -> bool:
    return bool(message.from_user and (not ADMIN_IDS or message.from_user.id in ADMIN_IDS))


@dp.message(Command("start", "help"))
async def cmd_start(message: Message) -> None:
    uid = message.from_user.id if message.from_user else 0
    await message.answer(
        "<b>Kawasakigram Badges Bot</b>\n\n"
        f"Твой Telegram ID: <code>{uid}</code>\n\n"
        "<b>Команды администратора:</b>\n"
        "• <code>/give &lt;id&gt; &lt;creator|team|sponsor&gt; [цвет] [текст]</code> — выдать бейдж\n"
        "• <code>/revoke &lt;id&gt;</code> — снять бейдж\n"
        "• <code>/list</code> — список всех бейджей\n"
        "• <code>/id</code> — узнать свой ID\n\n"
        "<b>Примеры:</b>\n"
        "• Аккаунт: <code>/give 123456789 creator</code>\n"
        "• Канал: <code>/give -1001234567890 creator 39E639 Официальный канал Kawasakigram</code>\n"
        "• Команда: <code>/give 987654321 team</code>\n"
        "• Спонсор: <code>/give 555555555 sponsor</code>\n\n"
        "💡 <i>Совет: просто перешли мне сообщение от пользователя или пост из канала — я сразу покажу его ID!</i>",
        parse_mode="HTML",
    )


@dp.message(Command("id"))
async def cmd_id(message: Message) -> None:
    uid = message.from_user.id if message.from_user else 0
    await message.answer(f"Твой ID: <code>{uid}</code>\nЧат ID: <code>{message.chat.id}</code>", parse_mode="HTML")


@dp.message(Command("give"))
async def cmd_give(message: Message) -> None:
    if not is_admin(message):
        await message.answer("⛔️ Нет прав администратора.")
        return

    parts = (message.text or "").split(maxsplit=3)
    if len(parts) < 3:
        await message.answer(
            "Использование:\n"
            "<code>/give &lt;id&gt; &lt;creator|team|sponsor&gt; [цвет_HEX] [текст]</code>\n\n"
            "Пример: <code>/give 123456789 creator</code>",
            parse_mode="HTML",
        )
        return

    peer_key = normalize_peer_key(parts[1])
    if not peer_key:
        await message.answer("❌ Неверный ID. Используй числовой ID пользователя, -100... для канала или -... для группы.")
        return

    role_info = ROLE_MAP.get(parts[2].lower())
    if not role_info:
        await message.answer("❌ Неизвестная роль. Доступны: <code>creator</code>, <code>team</code>, <code>sponsor</code>.", parse_mode="HTML")
        return

    kind, color, default_label = role_info
    custom_text: Optional[str] = None
    if len(parts) == 4:
        rest = parts[3].strip()
        first_word = rest.split(maxsplit=1)[0]
        m = HEX_COLOR_RE.match(first_word)
        if m:
            color = m.group(1).upper()
            remainder = rest[len(first_word):].strip()
            custom_text = remainder or None
        else:
            custom_text = rest

    upsert_badge(peer_key, kind, color, custom_text)
    await message.answer(
        f"✅ Бейдж выдан!\n"
        f"• Кому: <code>{peer_key}</code>\n"
        f"• Роль: <b>{default_label}</b> (<code>{kind}</code>)\n"
        f"• Цвет: <code>#{color}</code>\n"
        f"• Текст: {custom_text or '<i>по умолчанию</i>'}",
        parse_mode="HTML",
    )


@dp.message(Command("revoke"))
async def cmd_revoke(message: Message) -> None:
    if not is_admin(message):
        await message.answer("⛔️ Нет прав администратора.")
        return
    parts = (message.text or "").split(maxsplit=1)
    if len(parts) < 2:
        await message.answer("Использование: <code>/revoke &lt;id&gt;</code>", parse_mode="HTML")
        return
    peer_key = normalize_peer_key(parts[1])
    if not peer_key:
        await message.answer("❌ Неверный ID.")
        return
    removed = delete_badge(peer_key)
    await message.answer(f"🗑 Бейдж для <code>{peer_key}</code> удалён." if removed else f"ℹ️ У <code>{peer_key}</code> не было бейджа.", parse_mode="HTML")


@dp.message(Command("list"))
async def cmd_list(message: Message) -> None:
    if not is_admin(message):
        await message.answer("⛔️ Нет прав администратора.")
        return
    rows = list_badges()
    if not rows:
        await message.answer("Список бейджей пока пуст.")
        return
    lines = ["<b>Выданные бейджи:</b>"]
    for peer_key, kind, color, text, _ in rows[:50]:
        label = {"cr": "Создатель", "d": "Команда", "s": "Спонсор"}.get(kind, kind)
        extra = f" — {text}" if text else ""
        lines.append(f"• <code>{peer_key}</code> | {label} (#{color}){extra}")
    await message.answer("\n".join(lines), parse_mode="HTML")


@dp.message(F.forward_origin)
async def handle_forwarded(message: Message) -> None:
    origin = message.forward_origin
    target_id = None
    kind_label = "Объект"
    if hasattr(origin, "sender_user") and origin.sender_user:
        target_id = origin.sender_user.id
        kind_label = "Пользователь"
    elif hasattr(origin, "chat") and origin.chat:
        target_id = origin.chat.id
        kind_label = "Канал / Группа"
    if target_id is not None:
        await message.answer(
            f"🔎 {kind_label} ID: <code>{target_id}</code>\n\n"
            f"Выдать Создателя:\n<code>/give {target_id} creator</code>\n"
            f"Выдать Команду:\n<code>/give {target_id} team</code>\n"
            f"Выдать Спонсора:\n<code>/give {target_id} sponsor</code>",
            parse_mode="HTML",
        )
    else:
        await message.answer("ℹ️ Пользователь скрыл свой аккаунт при пересылке — используй его числовой ID.")


# === FastAPI HTTP Server ===
@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    bot_task = None
    bot = None
    if BOT_TOKEN:
        bot = Bot(token=BOT_TOKEN)
        bot_task = asyncio.create_task(dp.start_polling(bot, handle_signals=False))
    try:
        yield
    finally:
        if bot_task:
            bot_task.cancel()
        if bot:
            await bot.session.close()


app = FastAPI(title="Kawasakigram Badges API", lifespan=lifespan)


@app.get("/")
async def health():
    return {"service": "kawasakigram-badges", "status": "ok", "count": len(list_badges())}


@app.get("/v1/tg/badges")
async def get_badges(request: Request):
    body = build_table_json()
    etag = f'"{hashlib.sha256(body).hexdigest()[:16]}"'
    if request.headers.get("if-none-match") == etag:
        return Response(status_code=304, headers={"ETag": etag})
    return Response(content=body, media_type="application/json", headers={"ETag": etag})


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=PORT)
