import "dotenv/config";
import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { Bot } from "grammy";

// === Configuration ===
const BOT_TOKEN = (process.env.BOT_TOKEN || "").trim();
const GITHUB_TOKEN = (process.env.GITHUB_TOKEN || "").trim();
const GITHUB_REPO = (process.env.GITHUB_REPO || "blackcago/ghostgram").trim();
const GITHUB_FILE = (process.env.GITHUB_FILE || "v1/tg/badges").trim();
const ADMIN_IDS = new Set(
  (process.env.ADMIN_IDS || "7022157470")
    .split(",")
    .map((s) => s.trim())
    .filter((s) => /^-?\d+$/.test(s))
    .map((s) => Number(s))
);
const PORT = Number(process.env.PORT || 8080);
const DB_PATH = path.resolve(process.env.DB_PATH || "badges.json");

const ROLES = {
  creator: { k: "cr", c: "39E639", label: "Создатель Kawasakigram" },
  "создатель": { k: "cr", c: "39E639", label: "Создатель Kawasakigram" },
  cr: { k: "cr", c: "39E639", label: "Создатель Kawasakigram" },
  team: { k: "d", c: "0EA5E9", label: "Команда Kawasakigram" },
  "команда": { k: "d", c: "0EA5E9", label: "Команда Kawasakigram" },
  d: { k: "d", c: "0EA5E9", label: "Команда Kawasakigram" },
  sponsor: { k: "s", c: "F59E0B", label: "Спонсор Kawasakigram" },
  "спонсор": { k: "s", c: "F59E0B", label: "Спонсор Kawasakigram" },
  s: { k: "s", c: "F59E0B", label: "Спонсор Kawasakigram" },
};

const HEX_COLOR_RE = /^#?([0-9a-fA-F]{6})$/;

function normalizePeerKey(raw) {
  const s = String(raw || "").trim();
  if (/^[ucg]:\d+$/.test(s)) return s;
  if (/^-100\d+$/.test(s)) return `c:${s.slice(4)}`;
  if (/^-\d+$/.test(s)) return `g:${s.slice(1)}`;
  if (/^\d+$/.test(s)) return `u:${s}`;
  return null;
}

function escapeHtml(text) {
  return String(text)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

// === Storage: GitHub (if GITHUB_TOKEN set) or local JSON ===
function loadLocalTable() {
  try {
    if (fs.existsSync(DB_PATH)) {
      const parsed = JSON.parse(fs.readFileSync(DB_PATH, "utf8"));
      if (parsed && typeof parsed === "object" && parsed.b) return parsed;
    }
  } catch (err) {
    console.error("Failed to read local DB:", err);
  }
  return { s: "tg", v: 1, ts: Math.floor(Date.now() / 1000), b: {}, img: {} };
}

function saveLocalTable(table) {
  const tmp = `${DB_PATH}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(table, null, 2), "utf8");
  fs.renameSync(tmp, DB_PATH);
}

let cachedTable = loadLocalTable();

async function readBadges() {
  if (!GITHUB_TOKEN) {
    cachedTable = loadLocalTable();
    return { sha: null, table: cachedTable };
  }
  const res = await fetch(
    `https://api.github.com/repos/${GITHUB_REPO}/contents/${GITHUB_FILE}?ref=main`,
    {
      headers: {
        Authorization: `Bearer ${GITHUB_TOKEN}`,
        Accept: "application/vnd.github+json",
        "User-Agent": "Kawasakigram-Bot",
      },
    }
  );
  if (!res.ok) throw new Error(`GitHub GET ${res.status}`);
  const data = await res.json();
  const table = JSON.parse(Buffer.from(data.content, "base64").toString("utf8"));
  cachedTable = table;
  return { sha: data.sha, table };
}

async function writeBadges(table, sha, commitMsg) {
  const now = Math.floor(Date.now() / 1000);
  table.s = "tg";
  table.v = now;
  table.ts = now;
  table.img = table.img || {};
  cachedTable = table;

  if (!GITHUB_TOKEN) {
    saveLocalTable(table);
    return;
  }

  const content = Buffer.from(JSON.stringify(table), "utf8").toString("base64");
  const res = await fetch(
    `https://api.github.com/repos/${GITHUB_REPO}/contents/${GITHUB_FILE}`,
    {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${GITHUB_TOKEN}`,
        Accept: "application/vnd.github+json",
        "Content-Type": "application/json",
        "User-Agent": "Kawasakigram-Bot",
      },
      body: JSON.stringify({ message: commitMsg, content, sha, branch: "main" }),
    }
  );
  if (!res.ok) throw new Error(`GitHub PUT ${res.status}`);
}

// === HTTP API Server (for Render/Railway healthcheck + direct API) ===
const server = http.createServer((req, res) => {
  const urlPath = (req.url || "/").split("?")[0];

  if (req.method === "GET" && urlPath === "/") {
    res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
    res.end(
      JSON.stringify({
        service: "kawasakigram-badges",
        status: "ok",
        storage: GITHUB_TOKEN ? `github:${GITHUB_REPO}` : "local",
        count: Object.keys(cachedTable.b || {}).length,
      })
    );
    return;
  }

  if (req.method === "GET" && urlPath === "/v1/tg/badges") {
    const body = Buffer.from(JSON.stringify(cachedTable), "utf8");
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
  const isAdmin = (ctx) => Boolean(ctx.from && (ADMIN_IDS.size === 0 || ADMIN_IDS.has(ctx.from.id)));

  bot.command(["start", "help"], async (ctx) => {
    const uid = ctx.from?.id ?? 0;
    await ctx.reply(
      "<b>Kawasakigram Badges Bot</b>\n\n" +
        `Твой Telegram ID: <code>${uid}</code>\n\n` +
        "<b>Быстрая выдача (цвет и текст ставятся сами):</b>\n" +
        "• <code>/give &lt;id&gt; creator</code> — Создатель\n" +
        "• <code>/give &lt;id&gt; team</code> — Команда\n" +
        "• <code>/give &lt;id&gt; sponsor</code> — Спонсор\n\n" +
        "<b>Кастомный цвет/текст (по желанию):</b>\n" +
        "• <code>/give -1001234567890 creator 39E639 Официальный канал</code>\n\n" +
        "<b>Управление:</b>\n" +
        "• <code>/revoke &lt;id&gt;</code> — снять бейдж\n" +
        "• <code>/list</code> — список бейджей\n\n" +
        "💡 <i>Перешли мне сообщение или пост из канала — сразу покажу ID!</i>",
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
    const parts = (ctx.match || "").trim().split(/\s+/).filter(Boolean);
    if (parts.length < 2) {
      await ctx.reply("Пример: <code>/give 7022157470 creator</code>", { parse_mode: "HTML" });
      return;
    }
    const key = normalizePeerKey(parts[0]);
    const role = ROLES[parts[1].toLowerCase()];
    if (!key) {
      await ctx.reply("❌ Неверный ID.");
      return;
    }
    if (!role) {
      await ctx.reply("❌ Роль: <code>creator</code>, <code>team</code> или <code>sponsor</code>.", { parse_mode: "HTML" });
      return;
    }

    let color = role.c;
    let customText = null;
    if (parts.length >= 3) {
      const m = HEX_COLOR_RE.exec(parts[2]);
      if (m) {
        color = m[1].toUpperCase();
        customText = parts.slice(3).join(" ").trim() || null;
      } else {
        customText = parts.slice(2).join(" ").trim() || null;
      }
    }

    try {
      const { sha, table } = await readBadges();
      table.b = table.b || {};
      table.b[key] = customText ? { k: role.k, c: color, x: customText } : { k: role.k, c: color };
      await writeBadges(table, sha, `Give ${role.k} badge to ${key}`);
      await ctx.reply(
        `✅ Бейдж выдан!\n• Кому: <code>${key}</code>\n• Роль: <b>${role.label}</b>\n• Цвет: <code>#${color}</code>\n• Текст: ${customText ? escapeHtml(customText) : "<i>по умолчанию</i>"}`,
        { parse_mode: "HTML" }
      );
    } catch (err) {
      await ctx.reply(`❌ Ошибка: <code>${escapeHtml(err.message || err)}</code>`, { parse_mode: "HTML" });
    }
  });

  bot.command("revoke", async (ctx) => {
    if (!isAdmin(ctx)) {
      await ctx.reply("⛔️ Нет прав администратора.");
      return;
    }
    const key = normalizePeerKey((ctx.match || "").trim());
    if (!key) {
      await ctx.reply("Пример: <code>/revoke 7022157470</code>", { parse_mode: "HTML" });
      return;
    }
    try {
      const { sha, table } = await readBadges();
      if (!table.b || !table.b[key]) {
        await ctx.reply(`ℹ️ У <code>${key}</code> нет бейджа.`, { parse_mode: "HTML" });
        return;
      }
      delete table.b[key];
      await writeBadges(table, sha, `Revoke badge from ${key}`);
      await ctx.reply(`🗑 Бейдж для <code>${key}</code> удалён.`, { parse_mode: "HTML" });
    } catch (err) {
      await ctx.reply(`❌ Ошибка: <code>${escapeHtml(err.message || err)}</code>`, { parse_mode: "HTML" });
    }
  });

  bot.command("list", async (ctx) => {
    if (!isAdmin(ctx)) {
      await ctx.reply("⛔️ Нет прав администратора.");
      return;
    }
    try {
      const { table } = await readBadges();
      const entries = Object.entries(table.b || {});
      if (entries.length === 0) {
        await ctx.reply("Список бейджей пока пуст.");
        return;
      }
      const names = { cr: "Создатель", d: "Команда", s: "Спонсор" };
      const lines = ["<b>Выданные бейджи:</b>"];
      for (const [k, v] of entries.slice(0, 50)) {
        lines.push(`• <code>${k}</code> | ${names[v.k] || v.k} (#${v.c})${v.x ? ` — ${escapeHtml(v.x)}` : ""}`);
      }
      await ctx.reply(lines.join("\n"), { parse_mode: "HTML" });
    } catch (err) {
      await ctx.reply(`❌ Ошибка: <code>${escapeHtml(err.message || err)}</code>`, { parse_mode: "HTML" });
    }
  });

  bot.on("message:forward_origin", async (ctx) => {
    const origin = ctx.message.forward_origin;
    let targetId = null;
    if (origin.type === "user" && origin.sender_user) targetId = origin.sender_user.id;
    else if ((origin.type === "channel" || origin.type === "chat") && origin.chat) targetId = origin.chat.id;
    if (targetId !== null) {
      await ctx.reply(
        `🔎 ID: <code>${targetId}</code>\n\n` +
          `<code>/give ${targetId} creator</code>\n` +
          `<code>/give ${targetId} team</code>\n` +
          `<code>/give ${targetId} sponsor</code>`,
        { parse_mode: "HTML" }
      );
    } else {
      await ctx.reply("ℹ️ Пользователь скрыл аккаунт при пересылке.");
    }
  });

  bot.catch((err) => console.error("Bot error:", err));
  bot.start();
  console.log("Kawasakigram Badges Telegram bot started.");
}
