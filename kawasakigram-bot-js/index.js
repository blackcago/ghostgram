import "dotenv/config";
import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { Bot } from "grammy";

// === Configuration ===
const BOT_TOKEN = (process.env.BOT_TOKEN || "").trim();
const ADMIN_IDS = new Set(
  (process.env.ADMIN_IDS || "")
    .split(",")
    .map((s) => s.trim())
    .filter((s) => /^-?\d+$/.test(s))
    .map((s) => Number(s))
);
const PORT = Number(process.env.PORT || 8080);
const DB_PATH = path.resolve(process.env.DB_PATH || "badges.json");

const ROLE_MAP = {
  creator: { kind: "cr", color: "39E639", label: "Создатель Kawasakigram" },
  "создатель": { kind: "cr", color: "39E639", label: "Создатель Kawasakigram" },
  cr: { kind: "cr", color: "39E639", label: "Создатель Kawasakigram" },
  team: { kind: "d", color: "0EA5E9", label: "Команда Kawasakigram" },
  "команда": { kind: "d", color: "0EA5E9", label: "Команда Kawasakigram" },
  d: { kind: "d", color: "0EA5E9", label: "Команда Kawasakigram" },
  sponsor: { kind: "s", color: "F59E0B", label: "Спонсор Kawasakigram" },
  "спонсор": { kind: "s", color: "F59E0B", label: "Спонсор Kawasakigram" },
  s: { kind: "s", color: "F59E0B", label: "Спонсор Kawasakigram" },
};

const HEX_COLOR_RE = /^#?([0-9a-fA-F]{6})$/;

// === Storage (atomic JSON file) ===
function loadStore() {
  try {
    if (fs.existsSync(DB_PATH)) {
      const parsed = JSON.parse(fs.readFileSync(DB_PATH, "utf8"));
      if (parsed && typeof parsed === "object" && parsed.badges) {
        return parsed;
      }
    }
  } catch (err) {
    console.error("Failed to read badges DB:", err);
  }
  return { version: 1, updatedAt: Math.floor(Date.now() / 1000), badges: {} };
}

let store = loadStore();

function saveStore() {
  store.updatedAt = Math.floor(Date.now() / 1000);
  store.version = store.updatedAt;
  const tmp = `${DB_PATH}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(store, null, 2), "utf8");
  fs.renameSync(tmp, DB_PATH);
}

function normalizePeerKey(raw) {
  const s = String(raw || "").trim();
  if (/^[ucg]:\d+$/.test(s)) {
    const id = BigInt(s.slice(2));
    return id > 0n ? `${s.slice(0, 2)}${id}` : null;
  }
  if (/^-100\d+$/.test(s)) {
    const id = BigInt(s.slice(4));
    return id > 0n ? `c:${id}` : null;
  }
  if (/^-\d+$/.test(s)) {
    const id = BigInt(s.slice(1));
    return id > 0n ? `g:${id}` : null;
  }
  if (/^\d+$/.test(s)) {
    const id = BigInt(s);
    return id > 0n ? `u:${id}` : null;
  }
  return null;
}

function buildTableBuffer() {
  const b = {};
  for (const [peerKey, item] of Object.entries(store.badges)) {
    const entry = { k: item.kind, c: item.color };
    if (item.text) entry.x = item.text;
    b[peerKey] = entry;
  }
  const payload = {
    s: "tg",
    v: store.version || 1,
    ts: store.updatedAt || Math.floor(Date.now() / 1000),
    b,
    img: {},
  };
  return Buffer.from(JSON.stringify(payload), "utf8");
}

function escapeHtml(text) {
  return String(text)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

// === HTTP API Server ===
const server = http.createServer((req, res) => {
  const urlPath = (req.url || "/").split("?")[0];

  if (req.method === "GET" && urlPath === "/") {
    const body = JSON.stringify({
      service: "kawasakigram-badges",
      status: "ok",
      count: Object.keys(store.badges).length,
    });
    res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
    res.end(body);
    return;
  }

  if (req.method === "GET" && urlPath === "/v1/tg/badges") {
    const body = buildTableBuffer();
    const etag = `"${crypto.createHash("sha256").update(body).digest("hex").slice(0, 16)}"`;
    if (req.headers["if-none-match"] === etag) {
      res.writeHead(304, { ETag: etag });
      res.end();
      return;
    }
    res.writeHead(200, {
      "Content-Type": "application/json; charset=utf-8",
      ETag: etag,
      "Cache-Control": "no-cache",
    });
    res.end(body);
    return;
  }

  res.writeHead(404, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify({ error: "Not found" }));
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`Kawasakigram Badges API listening on http://0.0.0.0:${PORT}`);
});

// === Telegram Bot ===
if (!BOT_TOKEN) {
  console.warn("BOT_TOKEN is not set — running HTTP API only.");
} else {
  const bot = new Bot(BOT_TOKEN);

  const isAdmin = (ctx) =>
    Boolean(ctx.from && (ADMIN_IDS.size === 0 || ADMIN_IDS.has(ctx.from.id)));

  bot.command(["start", "help"], async (ctx) => {
    const uid = ctx.from?.id ?? 0;
    await ctx.reply(
      "<b>Kawasakigram Badges Bot (Node.js)</b>\n\n" +
        `Твой Telegram ID: <code>${uid}</code>\n\n` +
        "<b>Команды администратора:</b>\n" +
        "• <code>/give &lt;id&gt; &lt;creator|team|sponsor&gt; [цвет] [текст]</code> — выдать бейдж\n" +
        "• <code>/revoke &lt;id&gt;</code> — снять бейдж\n" +
        "• <code>/list</code> — список всех бейджей\n" +
        "• <code>/id</code> — узнать свой ID\n\n" +
        "<b>Примеры:</b>\n" +
        "• Аккаунт: <code>/give 123456789 creator</code>\n" +
        "• Канал: <code>/give -1001234567890 creator 39E639 Официальный канал Kawasakigram</code>\n" +
        "• Команда: <code>/give 987654321 team</code>\n" +
        "• Спонсор: <code>/give 555555555 sponsor</code>\n\n" +
        "💡 <i>Перешли мне сообщение от пользователя или пост из канала — я сразу покажу его ID!</i>",
      { parse_mode: "HTML" }
    );
  });

  bot.command("id", async (ctx) => {
    await ctx.reply(
      `Твой ID: <code>${ctx.from?.id ?? 0}</code>\nЧат ID: <code>${ctx.chat?.id ?? 0}</code>`,
      { parse_mode: "HTML" }
    );
  });

  bot.command("give", async (ctx) => {
    if (!isAdmin(ctx)) {
      await ctx.reply("⛔️ Нет прав администратора.");
      return;
    }

    const argsText = (ctx.match || "").trim();
    const parts = argsText.split(/\s+/);
    if (parts.length < 2 || !parts[0]) {
      await ctx.reply(
        "Использование:\n" +
          "<code>/give &lt;id&gt; &lt;creator|team|sponsor&gt; [цвет_HEX] [текст]</code>\n\n" +
          "Пример: <code>/give 123456789 creator</code>",
        { parse_mode: "HTML" }
      );
      return;
    }

    const peerKey = normalizePeerKey(parts[0]);
    if (!peerKey) {
      await ctx.reply(
        "❌ Неверный ID. Используй числовой ID пользователя, -100... для канала или -... для группы."
      );
      return;
    }

    const role = ROLE_MAP[parts[1].toLowerCase()];
    if (!role) {
      await ctx.reply(
        "❌ Неизвестная роль. Доступны: <code>creator</code>, <code>team</code>, <code>sponsor</code>.",
        { parse_mode: "HTML" }
      );
      return;
    }

    let color = role.color;
    let customText = null;
    if (parts.length >= 3) {
      const restTokens = parts.slice(2);
      const colorMatch = HEX_COLOR_RE.exec(restTokens[0]);
      if (colorMatch) {
        color = colorMatch[1].toUpperCase();
        customText = restTokens.slice(1).join(" ").trim() || null;
      } else {
        customText = restTokens.join(" ").trim() || null;
      }
    }

    store.badges[peerKey] = {
      kind: role.kind,
      color,
      text: customText,
      updatedAt: Math.floor(Date.now() / 1000),
    };
    saveStore();

    await ctx.reply(
      "✅ Бейдж выдан!\n" +
        `• Кому: <code>${peerKey}</code>\n` +
        `• Роль: <b>${role.label}</b> (<code>${role.kind}</code>)\n` +
        `• Цвет: <code>#${color}</code>\n` +
        `• Текст: ${customText ? escapeHtml(customText) : "<i>по умолчанию</i>"}`,
      { parse_mode: "HTML" }
    );
  });

  bot.command("revoke", async (ctx) => {
    if (!isAdmin(ctx)) {
      await ctx.reply("⛔️ Нет прав администратора.");
      return;
    }
    const rawId = (ctx.match || "").trim();
    const peerKey = normalizePeerKey(rawId);
    if (!peerKey) {
      await ctx.reply("Использование: <code>/revoke &lt;id&gt;</code>", { parse_mode: "HTML" });
      return;
    }
    if (store.badges[peerKey]) {
      delete store.badges[peerKey];
      saveStore();
      await ctx.reply(`🗑 Бейдж для <code>${peerKey}</code> удалён.`, { parse_mode: "HTML" });
    } else {
      await ctx.reply(`ℹ️ У <code>${peerKey}</code> не было бейджа.`, { parse_mode: "HTML" });
    }
  });

  bot.command("list", async (ctx) => {
    if (!isAdmin(ctx)) {
      await ctx.reply("⛔️ Нет прав администратора.");
      return;
    }
    const entries = Object.entries(store.badges);
    if (entries.length === 0) {
      await ctx.reply("Список бейджей пока пуст.");
      return;
    }
    const labels = { cr: "Создатель", d: "Команда", s: "Спонсор" };
    const lines = ["<b>Выданные бейджи:</b>"];
    for (const [peerKey, item] of entries.slice(0, 50)) {
      const label = labels[item.kind] || item.kind;
      const extra = item.text ? ` — ${escapeHtml(item.text)}` : "";
      lines.push(`• <code>${peerKey}</code> | ${label} (#${item.color})${extra}`);
    }
    await ctx.reply(lines.join("\n"), { parse_mode: "HTML" });
  });

  bot.on("message:forward_origin", async (ctx) => {
    const origin = ctx.message.forward_origin;
    let targetId = null;
    let kindLabel = "Объект";
    if (origin.type === "user" && origin.sender_user) {
      targetId = origin.sender_user.id;
      kindLabel = "Пользователь";
    } else if ((origin.type === "channel" || origin.type === "chat") && origin.chat) {
      targetId = origin.chat.id;
      kindLabel = "Канал / Группа";
    }
    if (targetId !== null) {
      await ctx.reply(
        `🔎 ${kindLabel} ID: <code>${targetId}</code>\n\n` +
          `Выдать Создателя:\n<code>/give ${targetId} creator</code>\n` +
          `Выдать Команду:\n<code>/give ${targetId} team</code>\n` +
          `Выдать Спонсора:\n<code>/give ${targetId} sponsor</code>`,
        { parse_mode: "HTML" }
      );
    } else {
      await ctx.reply("ℹ️ Пользователь скрыл свой аккаунт при пересылке — используй его числовой ID.");
    }
  });

  bot.catch((err) => {
    console.error("Bot error:", err);
  });

  bot.start();
  console.log("Kawasakigram Badges Telegram bot started.");
}
