
// --- 1. 静态配置与常量 ---
const DB_INIT_DONE = { done: false };
// In-memory per-isolate caches (Workers isolates are recycled; D1 remains the source of truth).
const USER_CACHE = new Map(); // user_id -> { u, ts }
const USER_CACHE_TTL_MS = 30000;
const RL_MEM = new Map(); // rate-limit bucket key -> { count, bucket }
const REGEX_CACHE = new Map(); // pattern -> { re, ts }
const REGEX_CACHE_TTL_MS = 60000;

const CACHE = {
  data: {},
  ts: 0,
  ttl: 60000,
  locks: new Set(), // isolate 内短 TTL 防抖（不用于分布式一致性）
  admin: {
    ts: 0,
    ttl: 60000,
    primarySet: new Set(),
    authSet: new Set()
  },
  // 清理节流：避免每个请求都触发清理
  cleanup: {
    processed_updates_ts: 0,
    ratelimits_ts: 0,
    messages_ts: 0
  }
};

const DEFAULTS = {
  // 基础
  welcome_msg: "欢迎 {name}！请先完成验证。",

  // 验证
  enable_verify: "true",
  enable_qa_verify: "true",
  enable_image_captcha: "false", // v3.71: SVG image captcha switch (default off)
  captcha_mode: "turnstile", // turnstile 或 recaptcha
  verif_q: "1+1=?\n提示：答案在简介中。",
  verif_a: "2",

  // 风控
  block_threshold: "5",
  enable_admin_receipt: "true", // 保留但不再使用（已按需求移除文字回执）

  // 转发开关
  enable_image_forwarding: "true",
  enable_link_forwarding: "true",
  enable_text_forwarding: "true",
  enable_channel_forwarding: "true",
  enable_forward_forwarding: "true",
  enable_audio_forwarding: "true",
  enable_sticker_forwarding: "true",

  // 话题与列表
  backup_group_id: "",
  unread_topic_id: "",
  blocked_topic_id: "",
  busy_mode: "false",
  busy_msg: "当前是非营业时间，消息已收到，管理员稍后回复。",
  block_keywords: "[]",
  keyword_responses: "[]",
  authorized_admins: "[]",
  // NEW (optimized): verify_mode turnstile|qa|emoji|quiz|emoji_then_turnstile|off (default turnstile = old behaviour)
  verify_mode: "turnstile",
  // NEW (v3.2, haiku v3.73 patch 1): CAS blacklist + first-link hold switches.
  // Both default "false" (off) so a fresh deploy behaves exactly like the
  // original: v3.1 had CAS on-but-only-in-inline-modes and the hold always on
  // with no way to switch either off. Turn them on in the admin panel (base page).
  enable_cas: "false",
  enable_first_link_hold: "false",
  // NEW: allow-listed domains for the first-link hold (JSON list, e.g. ["example.com"])
  allow_domains: "[]",
  // NEW: sticker_quiz data model only, Rose format [{id,fileId,question,answer,wrong:[]}]; empty = fall back to emoji
  sticker_challenges: "[]"
};

// 已送达 reaction
const DELIVERED_REACTION = "👍";

// 幂等/限流/锁参数
const PROCESSED_UPDATES_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7d
const RATELIMIT_CLEANUP_TTL_MS = 10 * 60 * 1000; // ratelimits 仅保留 10min

// 私聊消息限流（跨实例）
const RATELIMIT_USER_WINDOW_MS = 2000; // 2s
const RATELIMIT_USER_MAX = 6; // 每用户 2s 最多 6 条
const RATELIMIT_GLOBAL_WINDOW_MS = 10000; // 10s
const RATELIMIT_GLOBAL_MAX = 250; // 全局 10s 最多 250 条

// /submit_token 限流（防滥用）
const SUBMIT_RL_WINDOW_MS = 60000; // 60s
const SUBMIT_RL_IP_MAX = 30; // 每 IP 每分钟最多 30 次（含失败）
const SUBMIT_RL_UID_MAX = 10; // 每 uid 每分钟最多 10 次（含失败）

// 话题创建锁
const TOPIC_LOCK_STALE_MS = 60 * 1000; // 话题创建锁 1min 视为过期
const TOPIC_LOCK_POLL_MAX = 8; // 轮询次数减少
const TOPIC_LOCK_POLL_BASE_MS = 160; // 指数退避 base

// 验证 nonce
const VERIFY_NONCE_TTL_MS = 15 * 60 * 1000; // 15min
const IMG_CAPTCHA_TTL_MS = 10 * 60 * 1000; // v3.71: SVG image captcha answer valid 10 min
const INBOX_CARD_MAX_AGE_MS = 40 * 60 * 60 * 1000; // v3 (haiku idea): inbox cards older than 40h are replaced, not edited

// messages TTL
const MESSAGES_TTL_DAYS = 30;

// NEW: inline verification (Rose-portable)
const VERIFY_CHALLENGE_TTL_MS = 5 * 60 * 1000; // 5 min, single-use
const VERIFY_MAX_ATTEMPTS = 3;
const VERIFY_ESCALATE_AFTER = 2; // emoji_then_turnstile: escalate after 2 failed attempts
const VERIFY_LOCK_MS = 10 * 60 * 1000; // 10-min lock after max attempts
const VERIFY_MODES = ["turnstile", "qa", "emoji", "quiz", "emoji_then_turnstile", "off", "curve_drag"];
const HONEYPOT_BUTTON_TEXT = "\u{1F6AB} \u{9632}\u{9632} \u{9632}\u{9632} \u{00B7} \u{70B9}\u{6B64}\u{76F4}\u{63A5}\u{76EE}\u{5B9A}\u{9501}";
// Rose LOCAL_QUESTIONS (12, verbatim) + 4 extra, so the bank is >= 12
const LOCAL_QUESTIONS = [
  { q: "\u{51B0}\u{878D}\u{5316}\u{540E}\u{4F1A}\u{53D8}\u{6210}\u{4EC0}\u{4E48}\u{ff1f}", ok: "\u{6C34}", bad: ["\u{77F3}\u{5934}", "\u{6728}\u{5934}", "\u{706B}"] },
  { q: "\u{6B63}\u{5E38}\u{4EBA}\u{6709}\u{51E0}\u{53EA}\u{773C}\u{775B}\u{ff1f}", ok: "2", bad: ["1", "3", "4"] },
  { q: "\u{4EE5}\u{4E0B}\u{54EA}\u{4E2A}\u{5C5E}\u{4E8E}\u{6C34}\u{679C}\u{ff1f}", ok: "\u{9999}\u{8549}", bad: ["\u{767D}\u{83DC}", "\u{732A}\u{8089}", "\u{5927}\u{7C73}"] },
  { q: "1 \u{52A0} 2 \u{7B49}\u{4E8E}\u{51E0}\u{ff1f}", ok: "3", bad: ["2", "4", "5"] },
  { q: "5 \u{51CF} 2 \u{7B49}\u{4E8E}\u{51E0}\u{ff1f}", ok: "3", bad: ["1", "2", "4"] },
  { q: "2 \u{4E58}\u{4EE5} 3 \u{7B49}\u{4E8E}\u{51E0}\u{ff1f}", ok: "6", bad: ["4", "5", "7"] },
  { q: "10 \u{52A0} 5 \u{7B49}\u{4E8E}\u{51E0}\u{ff1f}", ok: "15", bad: ["10", "12", "20"] },
  { q: "\u{661F}\u{671F}\u{4E00}\u{7684}\u{540E}\u{9762}\u{662F}\u{661F}\u{671F}\u{51E0}\u{ff1f}", ok: "\u{661F}\u{671F}\u{4E8C}", bad: ["\u{661F}\u{671F}\u{65E5}", "\u{661F}\u{671F}\u{4E94}", "\u{661F}\u{671F}\u{4E09}"] },
  { q: "\u{9C7C}\u{901A}\u{5E38}\u{751F}\u{6D3B}\u{5728}\u{54EA}\u{91CC}\u{ff1f}", ok: "\u{6C34}\u{91CC}", bad: ["\u{6811}\u{4E0A}", "\u{571F}\u{91CC}", "\u{706B}\u{91CC}"] },
  { q: "\u{592A}\u{9633}\u{4ECE}\u{54EA}\u{4E2A}\u{65B9}\u{5411}\u{5347}\u{8D77}\u{ff1f}", ok: "\u{4E1C}\u{65B9}", bad: ["\u{897F}\u{65B9}", "\u{5357}\u{65B9}", "\u{5317}\u{65B9}"] },
  { q: "\u{6674}\u{6717}\u{7684}\u{5929}\u{7A7A}\u{901A}\u{5E38}\u{662F}\u{4EC0}\u{4E48}\u{989C}\u{8272}\u{ff1f}", ok: "\u{84DD}\u{8272}", bad: ["\u{7EFF}\u{8272}", "\u{7EA2}\u{8272}", "\u{7D2B}\u{8272}"] },
  { q: "\u{6211}\u{4EEC}\u{7528}\u{4EC0}\u{4E48}\u{5668}\u{5B98}\u{542C}\u{58F0}\u{97F3}\u{ff1f}", ok: "\u{8033}\u{6735}", bad: ["\u{773C}\u{775B}", "\u{9F3B}\u{5B50}", "\u{5634}\u{5DF4}"] },
  { q: "\u{4E00}\u{5E74}\u{6709}\u{51E0}\u{4E2A}\u{5B63}\u{8282}\u{ff1f}", ok: "4", bad: ["2", "3", "5"] },
  { q: "\u{4EE5}\u{4E0B}\u{54EA}\u{4E2A}\u{662F}\u{52A8}\u{7269}\u{ff1f}", ok: "\u{732B}", bad: ["\u{82B1}", "\u{6811}", "\u{77F3}\u{5934}"] },
  { q: "\u{624B}\u{6307}\u{4E00}\u{5171}\u{6709}\u{51E0}\u{6839}\u{ff1f}", ok: "10", bad: ["8", "9", "11"] },
  { q: "\u{6C34}\u{5728}0\u{5EA6}\u{4EE5}\u{4E0B}\u{4F1A}\u{53D8}\u{6210}\u{4EC0}\u{4E48}\u{ff1f}", ok: "\u{51B0}", bad: ["\u{6C34}\u{84B8}\u{6C14}", "\u{6C99}", "\u{6CB9}"] }
];
const EMOJI_ITEMS = [
  { icon: "\u{1F353}", label: "\u{8349}\u{8393}" }, { icon: "\u{1F349}", label: "\u{897F}\u{74DC}" },
  { icon: "\u{1F34A}", label: "\u{6A58}\u{5B50}" }, { icon: "\u{1F34C}", label: "\u{9999}\u{8549}" },
  { icon: "\u{1F347}", label: "\u{8461}\u{8404}" }, { icon: "\u{1F339}", label: "\u{73AB}\u{7470}\u{82B1}" },
  { icon: "\u{1F33B}", label: "\u{5411}\u{65E5}\u{8475}" }, { icon: "\u{1F431}", label: "\u{5C0F}\u{732B}" },
  { icon: "\u{1F436}", label: "\u{5C0F}\u{72D7}" }, { icon: "\u{1F43C}", label: "\u{718A}\u{732B}" },
  { icon: "\u{1F680}", label: "\u{706B}\u{7BAD}" }, { icon: "\u{2708}\u{FE0F}", label: "\u{98DE}\u{673A}" },
  { icon: "\u{1F319}", label: "\u{6708}\u{4EAE}" }, { icon: "\u{2B50}", label: "\u{661F}\u{661F}" },
  { icon: "\u{2602}\u{FE0F}", label: "\u{96E8}\u{4F1E}" }, { icon: "\u{1F381}", label: "\u{793C}\u{7269}\u{76D2}" },
  { icon: "\u{1F3A7}", label: "\u{8033}\u{673A}" }, { icon: "\u{1F370}", label: "\u{86CB}\u{7CD5}" }
];
const ODD_ONE_PAIRS = [
  ["\u{1F338}", "\u{1F335}"], ["\u{1F315}", "\u{1F319}"], ["\u{1F34E}", "\u{1F34C}"],
  ["\u{1F431}", "\u{1F43C}"], ["\u{1F499}", "\u{1F497}"], ["\u{1F340}", "\u{1F341}"],
  ["\u{2B50}", "\u{2601}\u{FE0F}"], ["\u{1F369}", "\u{1F349}"], ["\u{1F680}", "\u{2602}\u{FE0F}"]
];
// NEW: CAS + first-link hold
const CAS_CACHE_TTL_MS = 24 * 60 * 60 * 1000; // 24h
const CAS_TIMEOUT_MS = 3000; // fail-open on timeout
const TRUSTED_VERIFIED_DAYS = 30; // verified >30 days => exempt from first-link hold

// Regex 安全策略（ReDoS 缓解）
const REGEX_MAX_PATTERN_LEN = 256;
const REGEX_MAX_TEXT_LEN = 512; // 仅对前 512 字符做 regex test，降低灾难性回溯伤害
const REGEX_REJECT_PATTERNS = [
  /\([^)]*\)\s*[+*{]/,
  /\(\s*\.\*\s*\)\s*\+/,
  /\(\s*\.\+\s*\)\s*\+/,
  /\\[1-9]/,
  /\(\?<=[\s\S]*\)/,
  /\(\?<![\s\S]*\)/
];

// v2: Telegram API error handling (see CHANGELOG B, A, G).
// Non-idempotent methods must NEVER be retried after a timeout / unknown outcome:
// Telegram may have processed the first attempt and only the response was lost,
// so a retry would double-send / double-create a topic.
const NON_IDEMPOTENT_METHODS = new Set([
  "sendMessage", "sendPhoto", "sendVideo", "sendAudio", "sendVoice", "sendDocument",
  "sendSticker", "sendAnimation", "sendMediaGroup", "sendLocation", "sendVenue",
  "sendContact", "sendPoll", "sendDice", "sendChatAction",
  "forwardMessage", "forwardMessages", "copyMessage", "copyMessages",
  "createForumTopic", "sendInvoice"
]);
// deleteMessage 48h rule (Telegram Bot API): "A message can only be deleted if it was
// sent less than 48 hours ago." Use a 5-minute safety margin.
const DELETE_MAX_AGE_SEC = 48 * 3600 - 300;
// callback_data: Telegram Bot API, InlineKeyboardButton, 1-64 bytes.
const CB_DATA_MAX_BYTES = 64;

// 消息类型定义
const MSG_TYPES = [
  {
    check: m => m.forward_from || m.forward_from_chat,
    key: "enable_forward_forwarding",
    name: "转发消息",
    extra: m => (m.forward_from_chat?.type === "channel" ? "enable_channel_forwarding" : null)
  },
  { check: m => m.audio || m.voice, key: "enable_audio_forwarding", name: "语音/音频" },
  { check: m => m.sticker || m.animation, key: "enable_sticker_forwarding", name: "贴纸/GIF" },
  { check: m => m.photo || m.video || m.document, key: "enable_image_forwarding", name: "媒体文件" },
  { check: m => (m.entities || []).some(e => ["url", "text_link"].includes(e.type)), key: "enable_link_forwarding", name: "链接" },
  { check: m => m.text, key: "enable_text_forwarding", name: "纯文本" }
];

// --- 2. 核心入口 ---
export default {
  async fetch(req, env, ctx) {
    // v3: dbInit awaited ONCE per isolate (haiku-style). The first request waits for
    // the tables to exist, so no racing first requests; later requests skip it.
    // ensureDbInit only sets DB_INIT_DONE on success, so a transient D1 failure is
    // retried on the next request instead of being silently forgotten.
    if (!DB_INIT_DONE.done) {
      try { await ensureDbInit(env); } catch (e) { console.error("DB Init Failed:", e); }
    }

    const url = new URL(req.url);

    try {
      if (req.method === "GET") {
        if (url.pathname === "/verify") return handleVerifyPage(url, env);
        if (url.pathname === "/") return new Response("Bot v3.71-optimized (Image Captcha Support)", { status: 200 });
      }

      if (req.method === "POST") {
        // /submit_token：外部网页回调，不走 webhook secret，但必须限流 + 强验签
        if (url.pathname === "/submit_token") return handleTokenSubmit(req, env, ctx);

        // Webhook secret_token 校验：拒绝非 Telegram
        if (!isTelegramWebhook(req, env)) {
          return new Response("Forbidden", { status: 403 });
        }

        try {
          const update = await req.json();

          // update 幂等去重（P1）
          const ok = await markUpdateOnce(update, env, ctx);
          if (!ok) return new Response("OK");

          ctx.waitUntil(handleUpdate(update, env, ctx).catch(e => console.error("handleUpdate failed:", e)));
          return new Response("OK");
        } catch {
          return new Response("Bad Request", { status: 400 });
        }
      }
    } catch (e) {
      console.error("Critical Worker Error:", e);
      return new Response("Internal Server Error", { status: 500 });
    }

    return new Response("404 Not Found", { status: 404 });
  },
  // Cron cleanup (set a trigger in the Cloudflare dashboard, e.g. every hour).
  // Probabilistic cleanup in markUpdateOnce / maybeCleanupMessages remains as fallback only.
  async scheduled(event, env, ctx) {
    ctx.waitUntil(cleanupAll(env));
  }
};

// --- 3. 数据库封装 ---
const safeParse = (str, fb = {}) => {
  try {
    return JSON.parse(str);
  } catch {
    return fb;
  }
};

const sql = async (env, query, args = [], type = "run") => {
  try {
    const stmt = env.TG_BOT_DB.prepare(query).bind(...(Array.isArray(args) ? args : [args]));
    return type === "run" ? await stmt.run() : await stmt[type]();
  } catch (e) {
    console.error(`SQL Fail [${query}]:`, e);
    if (query.match(/^(INSERT|UPDATE|DELETE|REPLACE|ALTER|CREATE)/i)) throw e;
    return null;
  }
};

const tryRun = async (env, query, args = []) => {
  try {
    const stmt = env.TG_BOT_DB.prepare(query).bind(...(Array.isArray(args) ? args : [args]));
    return await stmt.run();
  } catch {
    return null;
  }
};

async function getCfg(k, env) {
  const now = Date.now();
  // v2 (H): negative lookups are cached too. The resolved value (including "" for a
  // missing key) is stored in CACHE.data, so a missing key no longer re-SELECTs the
  // whole config table on every call. setCfg/deleteCfg set CACHE.ts=0, invalidating it.
  if (CACHE.ts && now - CACHE.ts < CACHE.ttl && CACHE.data[k] !== undefined) return CACHE.data[k];

  const rows = await sql(env, "SELECT * FROM config", [], "all");
  if (rows?.results) {
    CACHE.data = {};
    rows.results.forEach(r => (CACHE.data[r.key] = r.value));
    CACHE.ts = now;
  } else {
    // D1 read failed: do NOT cache a negative result; the next call retries the read.
    const envK = k.toUpperCase().replace(/_MSG|_Q|_A/, m => ({ _MSG: "_MESSAGE", _Q: "_QUESTION", _A: "_ANSWER" }[m]));
    return env[envK] || DEFAULTS[k] || "";
  }

  const envK = k.toUpperCase().replace(/_MSG|_Q|_A/, m => ({ _MSG: "_MESSAGE", _Q: "_QUESTION", _A: "_ANSWER" }[m]));
  const resolved = CACHE.data[k] ?? (env[envK] || DEFAULTS[k] || "");
  CACHE.data[k] = resolved; // cache the resolved (possibly "") value, not just D1 rows
  return resolved;
}

async function setCfg(k, v, env) {
  await sql(env, "INSERT OR REPLACE INTO config (key, value) VALUES (?, ?)", [k, v]);
  CACHE.ts = 0;
  // v2: admin-set cache must be invalidated too, otherwise a co-admin add/remove
  // (authorized_admins) takes up to 60s to take effect. Same for any config change.
  CACHE.admin.ts = 0;
}

// v2 (I): the ONLY way to delete a config row. A raw `DELETE FROM config` used to
// leave CACHE.data / CACHE.ts untouched, so e.g. admin_state:<id> survived for up to
// 60s after /cancel and the admin state machine re-entered input mode. Every
// direct DELETE FROM config in this file has been replaced with deleteCfg().
async function deleteCfg(k, env) {
  await sql(env, "DELETE FROM config WHERE key=?", k);
  CACHE.ts = 0;
  if (CACHE.data) delete CACHE.data[k];
  CACHE.admin.ts = 0;
}

function normalizeUserRow(u) {
  if (!u) return null;
  u.is_blocked = !!u.is_blocked;
  u.user_info = safeParse(u.user_info_json, {});
  u.topic_creating = !!u.topic_creating;
  u.topic_create_ts = u.topic_create_ts || 0;
  return u;
}

async function getUser(id, env) {
  const uid = id.toString();
  // Perf: 30s in-memory cache (D1 is the source of truth; updUser invalidates it).
  const cached = USER_CACHE.get(uid);
  if (cached && Date.now() - cached.ts < USER_CACHE_TTL_MS) return cached.u;
  // Existing user = 1 SELECT only.
  let u = await sql(env, "SELECT * FROM users WHERE user_id = ?", uid, "first");
  if (!u) {
    // New user: INSERT ... RETURNING * avoids the 2nd SELECT (old code: SELECT+INSERT+SELECT).
    try {
      u = await sql(env, "INSERT INTO users (user_id, user_state, user_info_json) VALUES (?, 'new', ?) RETURNING *", [uid, "{}"], "first");
    } catch {}
    if (!u) u = await sql(env, "SELECT * FROM users WHERE user_id = ?", uid, "first");
  }
  if (!u) {
    u = { user_id: uid, user_state: "new", is_blocked: 0, block_count: 0, topic_id: null, user_info_json: "{}", topic_creating: 0, topic_create_ts: 0 };
  }
  normalizeUserRow(u);
  USER_CACHE.set(uid, { u, ts: Date.now() });
  return u;
}

// Bypass the 30s user cache: topic-creation polling must see another isolate's write.
async function getUserFresh(id, env) { USER_CACHE.delete(id.toString()); return getUser(id, env); }

async function mergeUserInfo(id, patch, env, cachedInfo) {
  // v2 (K): the patch is ALWAYS merged over a FRESH read of user_info_json.
  // The old code merged over opts.cachedUserInfo (a up-to-30s-old USER_CACHE row, or a
  // whole stale user_info object spread by a caller), so a concurrent write in another
  // request / isolate (e.g. inbox_msg_id, card_msg_id, verify_nonce) was silently
  // overwritten with the stale value. cachedInfo is now only a fallback if the fresh
  // SELECT itself fails; it is never trusted as the merge base.
  let cur = null;
  try {
    const row = await sql(env, "SELECT user_info_json FROM users WHERE user_id = ?", id, "first");
    if (row) cur = safeParse(row.user_info_json || "{}", {});
  } catch {}
  if (cur === null && cachedInfo && typeof cachedInfo === "object") cur = cachedInfo;
  if (!cur || typeof cur !== "object") cur = {};
  const merged = { ...cur, ...(patch && typeof patch === "object" ? patch : {}) };
  return JSON.stringify(merged);
}

async function updUser(id, data, env, opts = {}) {
  const uid = id.toString();
  if (data.user_info) {
    data.user_info_json = await mergeUserInfo(uid, data.user_info, env, opts.cachedUserInfo);
    delete data.user_info;
  }
  // Invalidate the in-memory user cache on any write (esp. block/state/topic changes).
  USER_CACHE.delete(uid);

  const keys = Object.keys(data);
  if (!keys.length) return;

  const safeKeys = keys.filter(k =>
    ["user_state", "is_blocked", "block_count", "topic_id", "user_info_json", "topic_creating", "topic_create_ts"].includes(k)
  );
  if (!safeKeys.length) return;

  const q = `UPDATE users SET ${safeKeys.map(k => `${k}=?`).join(",")} WHERE user_id=?`;
  const v = [...safeKeys.map(k => (typeof data[k] === "boolean" ? (data[k] ? 1 : 0) : data[k])), id];
  try {
    await sql(env, q, v);
  } catch (e) {
    console.error("Update User Failed:", e);
  }
}

async function ensureDbInit(env) {
  if (DB_INIT_DONE.done) return;
  try { await dbInit(env); DB_INIT_DONE.done = true; }
  catch (e) { console.error("DB Init Failed:", e); }
}

// Cron / fallback cleanup: processed_updates (7d), ratelimits (10min), messages (30d),
// expired verify_challenges, stale cas_cache (24h), old spam_holds (30d).
async function cleanupAll(env) {
  if (!env.TG_BOT_DB) return;
  const now = Date.now();
  try {
    await env.TG_BOT_DB.batch([
      env.TG_BOT_DB.prepare("DELETE FROM processed_updates WHERE ts < ?").bind(now - PROCESSED_UPDATES_TTL_MS),
      env.TG_BOT_DB.prepare("DELETE FROM ratelimits WHERE ts < ?").bind(now - RATELIMIT_CLEANUP_TTL_MS),
      env.TG_BOT_DB.prepare("DELETE FROM messages WHERE date < ?").bind(Math.floor(now / 1000) - MESSAGES_TTL_DAYS * 86400),
      env.TG_BOT_DB.prepare("DELETE FROM verify_challenges WHERE expires_at < ?").bind(now),
      env.TG_BOT_DB.prepare("DELETE FROM cas_cache WHERE checked_at < ?").bind(now - CAS_CACHE_TTL_MS),
      env.TG_BOT_DB.prepare("DELETE FROM spam_holds WHERE created_at < ? AND status != 'held'").bind(now - 30 * 86400 * 1000)
    ]);
  } catch {}
}

async function dbInit(env) {
  if (!env.TG_BOT_DB) return;

  await env.TG_BOT_DB.batch([
    env.TG_BOT_DB.prepare(`CREATE TABLE IF NOT EXISTS config (key TEXT PRIMARY KEY, value TEXT)`),
    env.TG_BOT_DB.prepare(`CREATE TABLE IF NOT EXISTS users (
      user_id TEXT PRIMARY KEY,
      user_state TEXT DEFAULT 'new',
      is_blocked INTEGER DEFAULT 0,
      block_count INTEGER DEFAULT 0,
      topic_id TEXT,
      user_info_json TEXT DEFAULT '{}',
      topic_creating INTEGER DEFAULT 0,
      topic_create_ts INTEGER DEFAULT 0
    )`),
    env.TG_BOT_DB.prepare(`CREATE TABLE IF NOT EXISTS messages (
      user_id TEXT,
      message_id TEXT,
      text TEXT,
      date INTEGER,
      PRIMARY KEY (user_id, message_id)
    )`),
    env.TG_BOT_DB.prepare(`CREATE INDEX IF NOT EXISTS idx_messages_date ON messages(date)`),

    env.TG_BOT_DB.prepare(`CREATE TABLE IF NOT EXISTS processed_updates (
      update_id TEXT PRIMARY KEY,
      ts INTEGER
    )`),
    env.TG_BOT_DB.prepare(`CREATE INDEX IF NOT EXISTS idx_processed_updates_ts ON processed_updates(ts)`),

    env.TG_BOT_DB.prepare(`CREATE TABLE IF NOT EXISTS ratelimits (
      key TEXT PRIMARY KEY,
      ts INTEGER,
      count INTEGER
    )`),
    env.TG_BOT_DB.prepare(`CREATE INDEX IF NOT EXISTS idx_ratelimits_ts ON ratelimits(ts)`),
    // v3.71: admin_msgs records bot messages sent to each user, so topic-close
    // and /recall can delete them again. Restored from upload; v1/v2 had dropped it.
    env.TG_BOT_DB.prepare(`CREATE TABLE IF NOT EXISTS admin_msgs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id TEXT NOT NULL,
      message_id TEXT NOT NULL
    )`),
    env.TG_BOT_DB.prepare(`CREATE INDEX IF NOT EXISTS idx_admin_msgs_user ON admin_msgs(user_id)`),
    // NEW tables (optimized merge): verify_challenges / cas_cache / spam_holds
    env.TG_BOT_DB.prepare(`CREATE TABLE IF NOT EXISTS verify_challenges (
      verify_id TEXT PRIMARY KEY,
      user_id TEXT,
      mode TEXT,
      correct_index INTEGER,
      attempts INTEGER DEFAULT 0,
      expires_at INTEGER,
      created_at INTEGER
    )`),
    env.TG_BOT_DB.prepare(`CREATE INDEX IF NOT EXISTS idx_verify_challenges_user ON verify_challenges(user_id)`),
    env.TG_BOT_DB.prepare(`CREATE TABLE IF NOT EXISTS cas_cache (
      user_id TEXT PRIMARY KEY,
      is_spammer INTEGER,
      checked_at INTEGER
    )`),
    env.TG_BOT_DB.prepare(`CREATE TABLE IF NOT EXISTS spam_holds (
      id TEXT PRIMARY KEY,
      user_id TEXT,
      message_id TEXT,
      text TEXT,
      reason TEXT,
      status TEXT DEFAULT 'held',
      created_at INTEGER
    )`),
    env.TG_BOT_DB.prepare(`CREATE INDEX IF NOT EXISTS idx_spam_holds_user ON spam_holds(user_id)`),
    // NEW indexes for existing tables
    env.TG_BOT_DB.prepare(`CREATE INDEX IF NOT EXISTS idx_users_topic_id ON users(topic_id)`),
    env.TG_BOT_DB.prepare(`CREATE INDEX IF NOT EXISTS idx_messages_user_date ON messages(user_id, date)`),
    env.TG_BOT_DB.prepare(`CREATE INDEX IF NOT EXISTS idx_users_is_blocked ON users(is_blocked)`)
  ]);

  await ensureUserColumns(env);
}

async function ensureUserColumns(env) {
  const info = await sql(env, "PRAGMA table_info(users)", [], "all");
  const cols = new Set((info?.results || []).map(r => r.name));

  const alters = [];
  if (!cols.has("topic_creating")) alters.push(`ALTER TABLE users ADD COLUMN topic_creating INTEGER DEFAULT 0`);
  if (!cols.has("topic_create_ts")) alters.push(`ALTER TABLE users ADD COLUMN topic_create_ts INTEGER DEFAULT 0`);

  for (const q of alters) {
    try {
      await sql(env, q);
    } catch {}
  }
}

// --- 4. Telegram API（带重试退避） ---
// v2 (B): retry rules, verified against the Telegram Bot API behaviour:
// - Retry ONLY: 429 (honour parameters.retry_after, capped at 30s; if retry_after is
//   larger, do NOT retry — throw a RateLimited error carrying retry_after so the caller
//   can back off instead of hammering Telegram) and 5xx / network errors, and ONLY for
//   idempotent methods (get*, edit*, delete*, answerCallbackQuery, set*, pin*).
// - NEVER retry: any other 4xx (400/401/403/404/409...). 403 "bot was blocked by the
//   user" / "Forbidden" means the target is gone; retrying cannot fix it.
// - NEVER retry a non-idempotent method (send*/forward*/copy*/createForumTopic) after
//   a network timeout or any error without a definitive Telegram response: the first
//   attempt may have been processed and only the response lost, so a retry would
//   double-send / double-create. In that case throw an error whose message starts
//   with "TG_UNKNOWN_OUTCOME:" so callers can log it instead of re-sending.
// - A 429 on a non-idempotent method IS safe to retry: Telegram did not process it.
// - A 5xx response is a definitive failure response, but for a non-idempotent method
//   we still do not retry it: a 5xx can be raised after partial processing, and the
//   cost of a duplicate send outweighs the cost of one dropped message (the caller
//   already logs / notifies the admin on failure).
function tgApiError(code, description, retryAfterSec) {
  const e = new Error(description || `TG API Error (${code})`);
  e.tgCode = code; e.retryAfterSec = retryAfterSec || 0;
  return e;
}
function isRetryableNetworkError(e) {
  const m = (e && e.message) || "";
  return e && (e.name === "TimeoutError" || e.name === "AbortError" || /network|fetch failed|ECONNRESET|ETIMEDOUT|aborted/i.test(m));
}
async function api(token, method, body) {
  const isNonIdempotent = NON_IDEMPOTENT_METHODS.has(method);
  const maxRetries = 3;
  const baseBackoff = [200, 500, 1200];
  const totalWaitCapMs = 30000; // v2: raised from 10s so a real retry_after can be honoured
  let waited = 0;

  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    let r = null, d = null, fetchErr = null;
    try {
      r = await fetch(`https://api.telegram.org/bot${token}/${method}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(8000)
      });
      d = await r.json().catch(() => null);
    } catch (e) { fetchErr = e; }

    if (fetchErr) {
      // No response at all: unknown outcome.
      if (isNonIdempotent) {
        const e = new Error(`TG_UNKNOWN_OUTCOME:${method}: ${fetchErr.message || fetchErr}`);
        e.tgUnknownOutcome = true;
        if (method !== "setMessageReaction") console.warn(`TG API Unknown Outcome [${method}]:`, fetchErr.message || fetchErr);
        throw e;
      }
      if (isRetryableNetworkError(fetchErr) && attempt < maxRetries) {
        const delayMs = baseBackoff[attempt] || 1200;
        if (waited + delayMs > totalWaitCapMs) break;
        waited += delayMs; await sleep(delayMs); continue;
      }
      if (method !== "setMessageReaction") console.warn(`TG API Fail [${method}]:`, fetchErr.message || fetchErr);
      throw fetchErr;
    }

    if (d && d.ok) return d.result;

    const errCode = (d && d.error_code) || (r && r.status) || 0;
    const retryAfterSec = Number((d && d.parameters && d.parameters.retry_after) || 0);
    const desc = (d && d.description) || `TG API Error (${errCode})`;

    if (errCode === 429 && attempt < maxRetries) {
      // 429 is safe to retry for every method: Telegram did not process the request.
      const delayMs = retryAfterSec ? retryAfterSec * 1000 : (baseBackoff[attempt] || 1200);
      if (delayMs > 30000) {
        const e = tgApiError(429, desc, retryAfterSec);
        if (method !== "setMessageReaction") console.warn(`TG API 429 [${method}]: retry_after=${retryAfterSec}s too long, not retrying`);
        throw e;
      }
      if (waited + delayMs > totalWaitCapMs) break;
      waited += delayMs; await sleep(delayMs); continue;
    }
    if (errCode === 429) throw tgApiError(429, desc, retryAfterSec);

    if (r && r.status >= 500 && !isNonIdempotent && attempt < maxRetries) {
      const delayMs = baseBackoff[attempt] || 1200;
      if (waited + delayMs > totalWaitCapMs) break;
      waited += delayMs; await sleep(delayMs); continue;
    }
    // 5xx on a non-idempotent method, and every other 4xx: do not retry.
    if (method !== "setMessageReaction") console.warn(`TG API Error [${method}]:`, desc);
    throw tgApiError(errCode, desc, retryAfterSec);
  }

  throw new Error(`TG API Retry Exhausted: ${method}`);
}

// --- 5. Webhook 校验 / 幂等 / 限流 / 清理 ---
function isTelegramWebhook(req, env) {
  const secret = (env.TELEGRAM_WEBHOOK_SECRET || "").toString();
  if (!secret) return false;
  const hdr = req.headers.get("X-Telegram-Bot-Api-Secret-Token") || "";
  return timingSafeEqualStr(hdr, secret);
}

function safeWaitUntil(ctx, p) {
  try {
    if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(p);
    else p.catch(() => {});
  } catch {
    try {
      p.catch(() => {});
    } catch {}
  }
}

function maybeCleanup(ctx, key, fn, minIntervalMs) {
  const now = Date.now();
  const last = CACHE.cleanup[key] || 0;
  if (now - last < minIntervalMs) return;
  CACHE.cleanup[key] = now;
  safeWaitUntil(ctx, fn());
}

async function markUpdateOnce(update, env, ctx) {
  try {
    const uid = (update && (update.update_id ?? update.updateId))?.toString();
    if (!uid) return true;

    const now = Date.now();
    const res = await tryRun(env, "INSERT OR IGNORE INTO processed_updates (update_id, ts) VALUES (?,?)", [uid, now]);
    // v2 (C): tryRun() returns null on a D1 error (it swallows the exception), and the
    // old code read that as changes===0 and returned false — discarding a real update.
    // Fail-open: a D1 error means dedup is unavailable, so process the update (a rare
    // duplicate is far cheaper than a lost message). Only a non-null result with
    // changes===0 is a genuine duplicate.
    if (res === null || res === undefined) return true;
    const changes = res?.meta?.changes ?? res?.changes ?? 0;
    if (!changes) return false;

    if ((now % 97) === 7) {
      maybeCleanup(ctx, "processed_updates_ts", async () => {
        const cutoff = now - PROCESSED_UPDATES_TTL_MS;
        await sql(env, "DELETE FROM processed_updates WHERE ts < ?", cutoff);
      }, 60_000);
    }

    return true;
  } catch {
    return true;
  }
}

async function bumpRateKey(env, key, now) {
  const q = `
    INSERT INTO ratelimits (key, ts, count) VALUES (?, ?, 1)
    ON CONFLICT(key) DO UPDATE SET count = ratelimits.count + 1, ts = excluded.ts
    RETURNING count
  `;
  const row = await sql(env, q, [key, now], "first");
  const c = Number(row?.count || 0);
  return c;
}

// Perf: one D1 batch() for user+global instead of 2 separate queries (used only on burst).
async function bumpRateKeysBatch(env, keys, now) {
  const q = `INSERT INTO ratelimits (key, ts, count) VALUES (?, ?, 1)
    ON CONFLICT(key) DO UPDATE SET count = ratelimits.count + 1, ts = excluded.ts RETURNING count`;
  try {
    const res = await env.TG_BOT_DB.batch(keys.map(k => env.TG_BOT_DB.prepare(q).bind(k, now)));
    return res.map(r => Number(r?.results?.[0]?.count || 0));
  } catch { return keys.map(() => 0); }
}

async function checkRateLimit(userId, env, ctx) {
  const now = Date.now();
  const uid = userId?.toString() || "";
  if (!uid) return { allowed: true, retryAfterMs: 0 };

  const userBucket = Math.floor(now / RATELIMIT_USER_WINDOW_MS);
  const globalBucket = Math.floor(now / RATELIMIT_GLOBAL_WINDOW_MS);
  const userKey = `u:${uid}:${userBucket}`;
  const globalKey = `g:${globalBucket}`;

  // Hybrid: in-memory token bucket first (no D1 round-trip on normal traffic).
  // Trade-off: in-memory is per-isolate, NOT cross-isolate; D1 confirm below keeps
  // cross-isolate abuse blocked. A burst split across isolates can pass the local
  // check once, but the D1 confirm on any bucket that exceeds the limit blocks it.
  const memTick = (key, bucket, windowMs) => {
    const e = RL_MEM.get(key);
    if (!e || e.bucket !== bucket) { RL_MEM.set(key, { count: 1, bucket, exp: now + windowMs }); return 1; }
    e.count += 1; return e.count;
  };
  if (RL_MEM.size > 2000) { const t = now; for (const [k, v] of RL_MEM) if (v.exp < t) RL_MEM.delete(k); }
  const ucMem = memTick(userKey, userBucket, RATELIMIT_USER_WINDOW_MS);
  const gcMem = memTick(globalKey, globalBucket, RATELIMIT_GLOBAL_WINDOW_MS);
  if (ucMem <= RATELIMIT_USER_MAX && gcMem <= RATELIMIT_GLOBAL_MAX) return { allowed: true, retryAfterMs: 0 };

  // v2: a local (in-memory) bucket that already exceeds the limit blocks immediately.
  // The old code consulted D1 here and re-allowed the request when the D1 count for
  // this bucket was still low (D1 starts at 1 on first insert), so a single-isolate
  // burst was allowed ~6 extra messages before D1 caught up. D1 is still bumped
  // (best-effort, cross-isolate accounting) but it can no longer re-allow a request
  // the local bucket already rejected.
  const [uc, gc] = await bumpRateKeysBatch(env, [userKey, globalKey], now);
  if (ucMem > RATELIMIT_USER_MAX) return { allowed: false, retryAfterMs: RATELIMIT_USER_WINDOW_MS };
  if (gcMem > RATELIMIT_GLOBAL_MAX) return { allowed: false, retryAfterMs: RATELIMIT_GLOBAL_WINDOW_MS };
  if ((now % 101) === 13) {
    maybeCleanup(ctx, "ratelimits_ts", async () => {
      const cutoff = now - RATELIMIT_CLEANUP_TTL_MS;
      await sql(env, "DELETE FROM ratelimits WHERE ts < ?", cutoff);
    }, 60_000);
  }
  if (gc > RATELIMIT_GLOBAL_MAX) return { allowed: false, retryAfterMs: RATELIMIT_GLOBAL_WINDOW_MS };
  if (uc > RATELIMIT_USER_MAX) return { allowed: false, retryAfterMs: RATELIMIT_USER_WINDOW_MS };
  return { allowed: true, retryAfterMs: 0 };
}

async function checkSubmitRateLimit(req, env, ctx, uidMaybe) {
  const now = Date.now();
  const ip = (req.headers.get("CF-Connecting-IP") || req.headers.get("X-Forwarded-For") || "").split(",")[0].trim() || "0.0.0.0";
  const bucket = Math.floor(now / SUBMIT_RL_WINDOW_MS);

  const ipKey = `s:ip:${ip}:${bucket}`;
  const ipCount = await bumpRateKey(env, ipKey, now);
  if (ipCount > SUBMIT_RL_IP_MAX) return { allowed: false, reason: "ip" };

  if (uidMaybe) {
    const uKey = `s:u:${uidMaybe}:${bucket}`;
    const uCount = await bumpRateKey(env, uKey, now);
    if (uCount > SUBMIT_RL_UID_MAX) return { allowed: false, reason: "uid" };
  }

  if ((now % 103) === 19) {
    maybeCleanup(ctx, "ratelimits_ts", async () => {
      const cutoff = now - RATELIMIT_CLEANUP_TTL_MS;
      await sql(env, "DELETE FROM ratelimits WHERE ts < ?", cutoff);
    }, 60_000);
  }

  return { allowed: true };
}

function maybeCleanupMessages(env, ctx) {
  const now = Date.now();
  if ((now % 131) !== 11) return;
  maybeCleanup(ctx, "messages_ts", async () => {
    const cutoffSec = Math.floor(now / 1000) - MESSAGES_TTL_DAYS * 86400;
    await sql(env, "DELETE FROM messages WHERE date < ?", cutoffSec);
  }, 10 * 60_000);
}

// --- 6. 主 update 分发 ---
async function handleUpdate(update, env, ctx) {
  const msg = update.message || update.edited_message;
  if (!msg) return update.callback_query ? handleCallback(update.callback_query, env) : null;

  if (update.edited_message && msg.chat.type === "private") return handleEdit(msg, env);

  // v3.71: 话题关闭 → 批量撤回 bot 发给用户的消息 (restored from upload)
  if (msg.forum_topic_closed && msg.chat.id.toString() === env.ADMIN_GROUP_ID && msg.message_thread_id) {
    return handleTopicClose(msg, env);
  }

  if (msg.chat.type === "private") await handlePrivate(msg, env, ctx);
  else if (msg.chat.id.toString() === env.ADMIN_GROUP_ID) await handleAdminReply(msg, env);
}

async function handleTopicClose(msg, env) {
  const tid = msg.message_thread_id.toString();
  const u = await sql(env, "SELECT user_id FROM users WHERE topic_id = ?", tid, "first");
  if (!u?.user_id) return;
  const uid = u.user_id;

  // 查出所有 bot 曾发给该用户的消息
  const rows = await sql(env, "SELECT message_id FROM admin_msgs WHERE user_id = ?", uid, "all");
  const msgIds = (rows?.results || []).map(r => r.message_id);

  // v3 (A): delete through safeDeleteMessage, not a silent catch. admin_msgs stores
  // no message date, so the date is unknown: safeDeleteMessage attempts the delete
  // once and reports gone/too-old instead of throwing. Messages older than 48h
  // cannot be deleted by Telegram and are simply skipped; the admin_msgs rows are
  // cleared either way so a later close does not retry them forever.
  let deleted = 0, skipped = 0;
  for (const mid of msgIds) {
    const r = await safeDeleteMessage(env.BOT_TOKEN, uid, parseInt(mid), null);
    if (r.ok) deleted++;
    else skipped++;
  }
  if (skipped) console.warn("handleTopicClose: could not delete", skipped, "of", msgIds.length, "messages for", uid, "(older than 48h or already gone)");

  // 清除记录 & 重置 topic_id，让用户下次联系时重建话题
  await sql(env, "DELETE FROM admin_msgs WHERE user_id = ?", uid);
  await updUser(uid, { topic_id: null }, env);
}

// --- 7. 管理员集合（Set 精确匹配） ---
function parseIdsToSet(str) {
  return new Set(
    (str || "")
      .toString()
      .split(/[,，]/)
      .map(s => s.trim())
      .filter(Boolean)
  );
}

async function getAdminSets(env) {
  const now = Date.now();
  if (CACHE.admin.ts && now - CACHE.admin.ts < CACHE.admin.ttl && CACHE.admin.primarySet.size) {
    return { primary: CACHE.admin.primarySet, auth: CACHE.admin.authSet };
  }

  const primary = parseIdsToSet(env.ADMIN_IDS || "");
  const authList = await getJsonCfg("authorized_admins", env);
  const auth = new Set([...primary, ...((Array.isArray(authList) ? authList : []).map(x => x.toString()))]);

  CACHE.admin.ts = now;
  CACHE.admin.primarySet = primary;
  CACHE.admin.authSet = auth;

  return { primary, auth };
}

async function isPrimaryAdmin(id, env) {
  const sets = await getAdminSets(env);
  return sets.primary.has(id.toString());
}

async function isAuthAdmin(id, env) {
  const sets = await getAdminSets(env);
  return sets.auth.has(id.toString());
}

// --- 8. 私聊处理（方案 S） ---
async function handlePrivate(msg, env, ctx) {
  const id = msg.chat.id.toString();
  const text = msg.text || "";
  const isStart = text.startsWith("/start");

  // ✅ 修复：屏蔽必须生效（不再 /start 自愈解封）
  // 先取用户，保证 block 生效是 DB 真实状态
  // v2: bypass the 30s USER_CACHE here. A block written on another isolate would
  // otherwise be invisible for up to 30s on this isolate and a blocked user could
  // keep sending. One extra SELECT per private message is the price of a correct
  // block check; the cache still serves every other getUser() call.
  const u0 = await getUserFresh(id, env);
  if (u0.is_blocked && !(await isAuthAdmin(id, env))) {
    // 降噪：10 秒内只提示一次
    const bk = `blocked_notice:${id}`;
    if (!CACHE.locks.has(bk)) {
      CACHE.locks.add(bk);
      setTimeout(() => CACHE.locks.delete(bk), 10000);
      api(env.BOT_TOKEN, "sendMessage", {
        chat_id: id,
        text: "🚫 您已被管理员屏蔽，无法发送消息。如有误判请联系管理员解除。"
      }).catch(() => {});
    }
    return;
  }

  // 限流（非管理员）
  if (!(await isAuthAdmin(id, env))) {
    const rl = await checkRateLimit(id, env, ctx);
    if (!rl.allowed) {
      const warnKey = `rlwarn:${id}`;
      if (!CACHE.locks.has(warnKey)) {
        CACHE.locks.add(warnKey);
        setTimeout(() => CACHE.locks.delete(warnKey), 10000);
        api(env.BOT_TOKEN, "sendMessage", { chat_id: id, text: "⏳ 请求过于频繁，请稍后再试。" }).catch(() => {});
      }
      return;
    }
  }

  // ✅ 新增：Primary Admin 私聊命令 /reset <id>
  if (text.startsWith("/reset") && (await isPrimaryAdmin(id, env))) {
    const parts = text.trim().split(/\s+/);
    const target = (parts[1] || "").trim();
    if (!target || !/^\d+$/.test(target)) {
      return api(env.BOT_TOKEN, "sendMessage", {
        chat_id: id,
        text: "用法：/reset <user_id>\n示例：/reset 123456789"
      });
    }
    await forceResetUserVerify(target, env);
    // 通知目标用户（失败静默）
    api(env.BOT_TOKEN, "sendMessage", {
      chat_id: target,
      text: "⚠️ 管理员要求您重新验证。\n请发送 /start 重新完成验证流程。"
    }).catch(() => {});
    return api(env.BOT_TOKEN, "sendMessage", { chat_id: id, text: `✅ 已重置用户 ${target} 的验证状态。` });
  }

  // v3.71: /recall <user_id> — delete all bot messages sent to that user (restored
  // from upload). Deletion goes through safeDeleteMessage (48h guard) instead of
  // upload's silent catch, so >48h messages are counted as failed, not retried.
  if (text.startsWith("/recall") && (await isAuthAdmin(id, env))) {
    const parts = text.trim().split(/\s+/);
    const target = (parts[1] || "").trim();
    if (!target || !/^\d+$/.test(target)) {
      return api(env.BOT_TOKEN, "sendMessage", { chat_id: id, text: "用法：/recall <user_id>\n示例：/recall 123456789\n\n将撤回 bot 发给该用户的所有消息。" });
    }
    const rows = await sql(env, "SELECT message_id FROM admin_msgs WHERE user_id = ?", target, "all");
    const msgIds = (rows?.results || []).map(r => r.message_id);
    if (!msgIds.length) {
      return api(env.BOT_TOKEN, "sendMessage", { chat_id: id, text: `ℹ️ 用户 ${target} 没有可撤回的消息记录。` });
    }
    let deleted = 0, failed = 0;
    for (const mid of msgIds) {
      const r = await safeDeleteMessage(env.BOT_TOKEN, target, parseInt(mid), null);
      if (r.ok) deleted++; else failed++;
    }
    await sql(env, "DELETE FROM admin_msgs WHERE user_id = ?", target);
    await updUser(target, { topic_id: null }, env);
    return api(env.BOT_TOKEN, "sendMessage", {
      chat_id: id,
      text: `✅ 撤回完成\n用户：<code>${target}</code>\n成功：${deleted} 条 / 失败：${failed} 条（超 48h 无法删除）\n话题已重置，用户下次发消息将建新话题。`,
      parse_mode: "HTML"
    });
  }


  // 管理员命令优先
  if (isStart) {
    if (await isPrimaryAdmin(id, env)) {
      if (ctx) ctx.waitUntil(registerCommands(env));
      return handleAdminConfig(id, null, "menu", null, null, env);
    }
  }

  if (text === "/help" && (await isAuthAdmin(id, env))) {
    return api(env.BOT_TOKEN, "sendMessage", {
      chat_id: id,
      text: "ℹ️ <b>帮助</b>\n• 回复消息即对话\n• /start 打开面板\n• /reset <id> 重置用户验证(仅主管理员)\n• /recall <id> 撤回发给该用户的所有消息",
      parse_mode: "HTML"
    });
  }

  // 继续使用 u0，避免重复读
  const u = u0;

  // 管理员免验证
  if (await isAuthAdmin(id, env)) {
    if (u.user_state !== "verified") await updUser(id, { user_state: "verified" }, env);
  }

  // 管理员状态机输入
  if (await isPrimaryAdmin(id, env)) {
    const stateStr = await getCfg(`admin_state:${id}`, env);
    if (stateStr) {
      const state = safeParse(stateStr);
      if (state.action === "input") return handleAdminInput(id, msg, state, env);
    }
  }

  // v3.2 (patch 1, pending_manual): a CAS-hit user held for manual review is
  // treated like pending_verification for /start reissue — /start returns the
  // hold notice via sendStart, never silently ignored — and any other message
  // is dropped here, so the user cannot reach admins. This guard sits OUTSIDE
  // the (verifyOn || qaOn || imgCaptchaOn) condition below, so the hold
  // survives even if verification is later switched off entirely.
  if (u.user_state === "pending_manual") {
    if (isStart) return sendStart(id, msg, env);
    return;
  }

  // 验证拦截 (v3.71: SVG image captcha is an independent gate, stacked with the others)
  const verifyOn = await getBool("enable_verify", env);
  const qaOn = await getBool("enable_qa_verify", env);
  const imgCaptchaOn = await getBool("enable_image_captcha", env);

  if (u.user_state !== "verified" && (verifyOn || qaOn || imgCaptchaOn)) {
    // v3.1 (haiku): /start always re-issues the verification step, BEFORE the
    // pending_verification / pending_qa answer handling below (which would
    // otherwise swallow "/start" as a Q&A answer) and before the "do not
    // re-send while waiting" guard. A pending user whose link/question was
    // lost can get a fresh one without an admin /reset. sendStart re-issues
    // the right step for the current mode: a new inline challenge for
    // pending_inline (emoji/quiz), a new nonce + web link for
    // pending_turnstile, the question again for pending_verification/qa.
    // Non-/start text is unchanged: pending_verification / pending_qa text is
    // still treated as a Q&A answer below.
    if (isStart) return sendStart(id, msg, env);
    if (u.user_state === "pending_verification" && text) return verifyAnswer(id, text, env);
    // v3.71: after the web verification passes, the flow may land in pending_qa;
    // an answer in that state is a Q&A answer, not a new message.
    if (u.user_state === "pending_qa" && text) return verifyAnswer(id, text, env);
    // NEW: inline emoji/quiz challenge is already on screen; do not re-send Turnstile.
    if (u.user_state === "pending_inline") {
      if (text && !text.startsWith("/")) return api(env.BOT_TOKEN, "sendMessage", { chat_id: id, text: "🛡️ 请先完成上方的验证，通过后即可发送消息。" });
      return sendStart(id, msg, env); // /start refreshes the challenge
    }
    // v3.71: do not re-send the welcome/verify prompt while already waiting
    // (pending_turnstile) — the user already has the verify button on screen.
    if (u.user_state !== "new") return;
    return sendStart(id, msg, env);
  }

  // 已验证：/start 不再触发验证；也不创建话题（方案 S）
  if (isStart) {
    if (u.topic_id) {
      await api(env.BOT_TOKEN, "sendMessage", {
        chat_id: id,
        text: "✅ <b>会话已连接</b>\n您可以直接发送消息，管理员会收到。",
        parse_mode: "HTML"
      });
    } else {
      await api(env.BOT_TOKEN, "sendMessage", {
        chat_id: id,
        text: "✅ 已验证。\n请直接发送消息以联系管理员。",
        parse_mode: "HTML"
      });
    }
    return;
  }

  await handleVerifiedMsg(msg, u, env, ctx);
}

// ✅ 强制重置用户验证状态（不解封、不改 topic_id）
async function forceResetUserVerify(userId, env) {
  const uid = userId.toString();
  // 清掉 nonce 并回到 new
  // user_info_json 是 JSON 字符串：用 mergeUserInfo 方式安全更新
  await updUser(uid, {
    user_state: "new",
    user_info: { verify_nonce: "", verify_nonce_ts: 0 }
  }, env);
}

// --- 9. Start 流程（确保验证弹出 + nonce） ---
async function sendStart(id, msg, env) {
  const u = await getUser(id, env);

  // 若用户被屏蔽（保险校验）
  if (u.is_blocked && !(await isAuthAdmin(id, env))) {
    return api(env.BOT_TOKEN, "sendMessage", {
      chat_id: id,
      text: "🚫 您已被管理员屏蔽，无法使用本 Bot。"
    }).catch(() => {});
  }

  if (u.user_state === "verified") {
    if (u.topic_id) {
      await api(env.BOT_TOKEN, "sendMessage", {
        chat_id: id,
        text: "✅ <b>会话已连接</b>\n您可以直接发送消息，管理员会收到。",
        parse_mode: "HTML"
      });
    } else {
      await api(env.BOT_TOKEN, "sendMessage", {
        chat_id: id,
        text: "✅ 已验证。\n请直接发送消息以联系管理员。",
        parse_mode: "HTML"
      });
    }
    return;
  }

  // v3.2 (patch 1, haiku v3.73 pending_manual): a CAS-hit user held for manual
  // review. Re-issuing /start returns the hold notice again (never silently
  // ignored, never re-runs CAS or the welcome flow), and this check sits
  // before the verify_mode "off" branch below so a held user can never be
  // auto-verified by switching verification off. Only an admin /reset
  // (user_state back to "new") clears the hold.
  if (u.user_state === "pending_manual") return sendManualHold(id, env);

  // NEW: 10-min lock after max inline-verification failures
  if (u.user_info?.verify_lock_until && Date.now() < Number(u.user_info.verify_lock_until)) {
    const mins = Math.ceil((Number(u.user_info.verify_lock_until) - Date.now()) / 60000);
    return api(env.BOT_TOKEN, "sendMessage", { chat_id: id, text: `⏳ 验证失败次数过多，请于 ${mins} 分钟后再发送 /start 重试。` });
  }

  // 欢迎语
  let welcomeRaw = await getCfg("welcome_msg", env);
  const name = escapeHTML(msg.from.first_name || "User");
  let media = null,
    txt = welcomeRaw;
  try {
    if (welcomeRaw.trim().startsWith("{")) {
      media = safeParse(welcomeRaw, null);
      if (media) txt = media.caption || "";
    }
  } catch {}
  txt = txt.replace(/{name}|{user}/g, name);

  if (media && media.type) {
    try {
      await api(env.BOT_TOKEN, `send${media.type.charAt(0).toUpperCase() + media.type.slice(1)}`, {
        chat_id: id,
        [media.type]: media.file_id,
        caption: txt,
        parse_mode: "HTML"
      });
    } catch {
      await api(env.BOT_TOKEN, "sendMessage", { chat_id: id, text: txt, parse_mode: "HTML" });
    }
  } else {
    await api(env.BOT_TOKEN, "sendMessage", { chat_id: id, text: txt, parse_mode: "HTML" });
  }

  const url = (env.WORKER_URL || "").replace(/\/$/, "");
  const vOn = await getBool("enable_verify", env);
  const qaOn = await getBool("enable_qa_verify", env);
  const imgCaptchaOn = await getBool("enable_image_captcha", env);

  // NEW: verify_mode dispatch (default turnstile = old behaviour; see file header).
  const verifyModeRaw = (await getCfg("verify_mode", env) || "turnstile").toString().trim().toLowerCase();
  const verifyMode = VERIFY_MODES.includes(verifyModeRaw) ? verifyModeRaw : "turnstile";
  if (verifyMode === "off") {
    await updUser(id, { user_state: "verified" }, env);
    return api(env.BOT_TOKEN, "sendMessage", { chat_id: id, text: "✅ 已验证。\n请直接发送消息以联系管理员。" });
  }

  // v3.2 (patch 1, haiku v3.73): CAS blacklist — new users only, first /start
  // only, OFF by default (enable_cas). v3.1 checked CAS only inside the inline
  // branches, so in the default turnstile mode CAS never ran at all; the check
  // now sits before the mode dispatch, so when switched on it applies in every
  // mode. A CAS hit must NEVER fall through to auto-verify: force the external
  // web captcha; if it cannot be offered (no site key), fall back to Q&A; if
  // that is off too, hold the user in pending_manual for a human (haiku v3.73
  // sendStart order, copied verbatim). "new" is NOT reused here: leaving the
  // user in "new" would re-run the CAS check and re-send the welcome flow on
  // every message, and an admin could not tell a held user from a fresh one.
  let casSpammer = false;
  if (u.user_state === "new" && (await getBool("enable_cas", env))) {
    casSpammer = (await checkCasBlacklist(id, env)).isSpammer;
  }
  if (casSpammer) {
    if (await sendTurnstileChallenge(id, env, { requireExternal: true })) return;
    if (qaOn) {
      await updUser(id, { user_state: "pending_verification" }, env);
      return api(env.BOT_TOKEN, "sendMessage", { chat_id: id, text: "❓ <b>安全提问</b>\n" + (await getCfg("verif_q", env)), parse_mode: "HTML" });
    }
    return sendManualHold(id, env);
  }

  if (verifyMode === "curve_drag") {
    // NOT PORTED: curve_drag needs Rose's 1522-line image encoder + drag-trail validation.
    // Stub: warn and fall back to Turnstile (see header).
    console.warn("verify_mode=curve_drag is not ported in this single-file build; falling back to turnstile");
  } else if (verifyMode === "qa") {
    await updUser(id, { user_state: "pending_verification" }, env);
    return api(env.BOT_TOKEN, "sendMessage", { chat_id: id, text: "❓ <b>安全提问</b>\n" + (await getCfg("verif_q", env)), parse_mode: "HTML" });
  } else if (verifyMode === "emoji" || verifyMode === "quiz" || verifyMode === "emoji_then_turnstile") {
    // v3.2: CAS is now checked before the mode dispatch (see above), so this
    // branch no longer needs its own CAS check or escalation fall-through.
    return sendInlineChallenge(id, msg, env, verifyMode === "quiz" ? "quiz" : "emoji");
  }

  // v3.71: the web verify page opens when EITHER the external captcha OR the SVG
  // image captcha is on (they stack on the same page). With both off this branch is
  // skipped and Q&A / auto-verify below applies, exactly as in upload.
  if ((vOn || imgCaptchaOn) && url) {
    const nonce = genNonce(24);
    const now = Date.now();
    await updUser(
      id,
      {
        user_state: "pending_turnstile",
        user_info: { verify_nonce: nonce, verify_nonce_ts: now }
      },
      env
    );

    await api(env.BOT_TOKEN, "sendMessage", {
      chat_id: id,
      text: "🛡️ <b>安全验证</b>\n请点击下方按钮完成人机验证以继续。",
      parse_mode: "HTML",
      reply_markup: {
        inline_keyboard: [
          [
            {
              text: "点击进行验证",
              web_app: { url: `${url}/verify?user_id=${encodeURIComponent(id)}&nonce=${encodeURIComponent(nonce)}` }
            }
          ]
        ]
      }
    });
  } else if (qaOn) {
    await updUser(id, { user_state: "pending_verification" }, env);
    await api(env.BOT_TOKEN, "sendMessage", {
      chat_id: id,
      text: "❓ <b>安全提问</b>\n" + (await getCfg("verif_q", env)),
      parse_mode: "HTML"
    });
  } else {
    await updUser(id, { user_state: "verified" }, env);
    await api(env.BOT_TOKEN, "sendMessage", { chat_id: id, text: "✅ 已验证。\n请直接发送消息以联系管理员。" });
  }
}

// --- 10. 已验证用户逻辑 ---
// v2 (L): the shared filter for NEW and EDITED messages. Edited messages used to
// bypass every filter — a user could send a clean message, then edit it into an ad
// or a blocked keyword and it would be forwarded to the admin topic untouched.
// Returns "ok" | "blocked" | "filtered" | "held". On "blocked" the block_count is
// already incremented (and the user is notified, except for edits where the admin
// topic is notified instead — see handleEdit).
// v3.4: opts.reason (optional object) is filled in with the outcome detail so
// handleEdit can label its admin notice: {kind:"keyword"} on blocked,
// {kind:"type", name: t.name} on filtered, {kind:"hold"} on held. Return values
// are unchanged; callers that do not pass opts.reason (e.g. handleVerifiedMsg)
// are unaffected.
async function runMessageFilters(msg, u, env, ctx, opts = {}) {
  const id = u.user_id;
  const isEdit = !!opts.isEdit;
  const text = msg.text || msg.caption || "";

  // A. 屏蔽词检测（v3.8 keywordHit：关键词只做字面匹配、且永不 normalize；
  //    只有消息侧 normalize 去混淆；re: 前缀的词才走正则。见 safeRegexTest）
  if (text) {
    const kws = await getJsonCfg("block_keywords", env);
    const normText = normalizeText(text);
    const hit = (Array.isArray(kws) ? kws : []).some(k => keywordHit(k, text, normText));
    if (hit) {
      const c = (u.block_count || 0) + 1;
      const max = parseInt(await getCfg("block_threshold", env), 10) || 5;
      await updUser(id, { block_count: c, is_blocked: c >= max }, env);
      u.block_count = c; u.is_blocked = c >= max;
      if (c >= max) await manageBlacklist(env, u, msg.from, true);
      if (!isEdit) {
        await api(env.BOT_TOKEN, "sendMessage", { chat_id: id, text: c >= max ? "❌ 您已被系统自动封禁" : `⚠️ 含有违禁词，请勿发送 (${c}/${max})` });
      }
      if (opts.reason) opts.reason.kind = "keyword"; // v3.4: label for handleEdit
      return "blocked";
    }
  }

  // B. 类型过滤
  for (const t of MSG_TYPES) {
    if (t.check(msg)) {
      // v3.2 (patch 3b, haiku v3.73): t.extra(msg) is null for a forward from a
      // regular user (only forward_from_chat === "channel" yields a key);
      // getBool(null) threw inside getCfg and the whole message was lost.
      // Fall back to the per-type key (enable_forward_forwarding here).
      const extraKey = t.extra ? t.extra(msg) : null;
      const enabled = await getBool(extraKey || t.key, env);
      if (!enabled && !(await isAuthAdmin(id, env))) {
        if (!isEdit) await api(env.BOT_TOKEN, "sendMessage", { chat_id: id, text: `⚠️ 系统不接收 ${t.name}` });
        if (opts.reason) { opts.reason.kind = "type"; opts.reason.name = t.name; } // v3.4: label for handleEdit
        return "filtered";
      }
      break;
    }
  }

  // First-link hold (new and edited messages alike). v3.2 (patch 1): OFF by
  // default (enable_first_link_hold); v3.1 held unconditionally with no switch.
  if (text && (await getBool("enable_first_link_hold", env))) {
    const held = await maybeHoldFirstLink(msg, u, env);
    if (held) {
      if (opts.reason) opts.reason.kind = "hold"; // v3.4: label for handleEdit
      return "held";
    }
  }
  return "ok";
}

async function handleVerifiedMsg(msg, u, env, ctx) {
  const id = u.user_id;

  // 保险：若中途被屏蔽（并发情况下），直接终止
  if (u.is_blocked && !(await isAuthAdmin(id, env))) return;

  const text = msg.text || msg.caption || "";

  // v2 (L): keyword + type filter + first-link hold now live in runMessageFilters,
  // shared with handleEdit so an edit cannot bypass them.
  const filterResult = await runMessageFilters(msg, u, env, ctx);
  if (filterResult !== "ok") return;

  // C. 自动回复（v3.8 keywordHit：与屏蔽词同一规则，关键词永不 normalize）
  if (text) {
    const rules = await getJsonCfg("keyword_responses", env);
    const normText2 = normalizeText(text);
    const match = (Array.isArray(rules) ? rules : []).find(r => r && keywordHit(r.keywords, text, normText2));
    if (match) api(env.BOT_TOKEN, "sendMessage", { chat_id: id, text: match.response }).catch(() => {});
  }

  // D. 忙碌回复
  if (await getBool("busy_mode", env)) {
    const now = Date.now();
    if (now - (u.user_info.last_busy_reply || 0) > 300000) {
      api(env.BOT_TOKEN, "sendMessage", { chat_id: id, text: "🌙 " + (await getCfg("busy_msg", env)) }).catch(() => {});
      await updUser(id, { user_info: { last_busy_reply: now } }, env, { cachedUserInfo: u.user_info });
    }
  }

  // E. 转发
  await relayToTopic(msg, u, env, ctx);
}

// --- 11. 转发到话题（D1 分布式幂等 + 指数退避轮询） ---
async function relayToTopic(msg, u, env, ctx) {
  const uid = u.user_id;

  // 保险：若中途被屏蔽（并发情况下），直接终止
  if (u.is_blocked && !(await isAuthAdmin(uid, env))) return;

  const uMeta = getUMeta(msg.from, u, msg.date);
  let tid = u.topic_id;

  if (!tid) {
    const now = Date.now();
    const staleBefore = now - TOPIC_LOCK_STALE_MS;

    const lockRes = await tryRun(
      env,
      `UPDATE users
       SET topic_creating=1, topic_create_ts=?
       WHERE user_id=?
         AND (topic_id IS NULL OR topic_id='')
         AND (topic_creating=0 OR topic_create_ts < ?)`,
      [now, uid, staleBefore]
    );

    const locked = (lockRes?.meta?.changes ?? lockRes?.changes ?? 0) === 1;

    if (locked) {
      try {
        const fresh = await getUserFresh(uid, env);
        if (fresh.topic_id) {
          tid = fresh.topic_id;
        } else {
          const t = await api(env.BOT_TOKEN, "createForumTopic", { chat_id: env.ADMIN_GROUP_ID, name: uMeta.topicName });
          tid = t.message_thread_id.toString();

          await updUser(uid, { topic_id: tid, topic_creating: 0, topic_create_ts: 0 }, env);
          u.topic_id = tid;

          await sendInfoCardToTopic(env, u, msg.from, tid, msg.date); // v3.71: pass msg.date so the card time matches
        }
      } catch (e) {
        console.error("Topic Create Error:", e);
        await updUser(uid, { topic_creating: 0 }, env);
        const existUser = await getUserFresh(uid, env);
        if (existUser.topic_id) tid = existUser.topic_id;
        else return api(env.BOT_TOKEN, "sendMessage", { chat_id: uid, text: "⚠️ 系统繁忙，请稍后重试" });
      }
    } else {
      for (let i = 0; i < TOPIC_LOCK_POLL_MAX; i++) {
        const delay = Math.min(1500, TOPIC_LOCK_POLL_BASE_MS * Math.pow(2, i)) + Math.floor(Math.random() * 60);
        await sleep(delay);

        const fresh = await getUserFresh(uid, env);
        if (fresh.topic_id) {
          tid = fresh.topic_id;
          u.topic_id = tid;
          break;
        }
      }

      if (!tid) {
        return api(env.BOT_TOKEN, "sendMessage", { chat_id: uid, text: "⚠️ 系统繁忙，请稍后重试" });
      }
    }
  }

  if (!tid) return;

  let relaySuccess = false;
  try {
    await api(env.BOT_TOKEN, "forwardMessage", {
      chat_id: env.ADMIN_GROUP_ID,
      from_chat_id: uid,
      message_id: msg.message_id,
      message_thread_id: tid
    });
    relaySuccess = true;
  } catch {
    try {
      const extra = {};
      if (msg.text) extra.text = msg.text;
      if (msg.caption) extra.caption = msg.caption;
      await api(env.BOT_TOKEN, "copyMessage", {
        chat_id: env.ADMIN_GROUP_ID,
        from_chat_id: uid,
        message_id: msg.message_id,
        message_thread_id: tid,
        ...extra
      });
      relaySuccess = true;
    } catch (cpErr) {
      console.error("Copy Failed:", cpErr);
      // v2 (G): only "message thread not found" clears THIS user's topic_id (the
      // forum topic was deleted, so recreating it on the next message is correct).
      // The old substring match ("thread" OR "not found") also fired on e.g.
      // "chat not found" (admin group deleted — recreating the topic fails the same
      // way) and "message not found" (the original message was deleted — the topic
      // still exists). Scope was always this one user, never all users — that part
      // of the report is refuted (see CHANGELOG G).
      if (isTopicGoneError(cpErr)) {
        await updUser(uid, { topic_id: null }, env);
        return api(env.BOT_TOKEN, "sendMessage", { chat_id: uid, text: "⚠️ 会话已过期，请重发" });
      }
    }
  }

  if (relaySuccess) {
    // v3.8 (review #2): a message with an unallowed external link that was
    // relayed normally proves the user — mark them trusted so later links are
    // not held. The hold-release path funnels through here too. Only when the
    // hold switch is on; otherwise the flag is meaningless.
    if (await getBool("enable_first_link_hold", env)) {
      try {
        const rText = msg.text || msg.caption || "";
        if (rText) {
          const rAllow = await getJsonCfg("allow_domains", env);
          if (scanMessageUrls(msg, rAllow).hasUnallowedLink) {
            await updUser(uid, { user_info: { link_ok: true } }, env);
          }
        }
      } catch {}
    }
    const dk = `delivered:${uid}:${msg.message_id}`;
    if (!CACHE.locks.has(dk)) {
      CACHE.locks.add(dk);
      setTimeout(() => CACHE.locks.delete(dk), 20000);
      markDelivered(env, uid, msg.message_id);
    }

    if (msg.text) {
      // Perf: messages INSERT + topic sync UPDATE in ONE D1 batch() (was sequential awaits).
      try {
        await env.TG_BOT_DB.batch([
          env.TG_BOT_DB.prepare("INSERT OR REPLACE INTO messages (user_id, message_id, text, date) VALUES (?,?,?,?)").bind(uid, msg.message_id, msg.text, msg.date),
          env.TG_BOT_DB.prepare("UPDATE users SET topic_id = ? WHERE user_id = ?").bind(tid, uid)
        ]);
      } catch {}
      maybeCleanupMessages(env, ctx);
    }

    await Promise.all([handleInbox(env, msg, u, tid, uMeta), handleBackup(msg, uMeta, env)]);
  }
}

async function markDelivered(env, chatId, messageId) {
  try {
    await api(env.BOT_TOKEN, "setMessageReaction", {
      chat_id: chatId,
      message_id: messageId,
      reaction: [{ type: "emoji", emoji: DELIVERED_REACTION }],
      is_big: false
    });
  } catch {}
}

// --- 12. 资料卡 ---
// --- 12. 资料卡 (防弹修复版) ---
async function sendInfoCardToTopic(env, u, tgUser, tid, date) {
  const meta = getUMeta(tgUser, u, date || Date.now() / 1000);
  try {
    // 第一次尝试：原汁原味带上所有按钮发送
    const card = await api(env.BOT_TOKEN, "sendMessage", {
      chat_id: env.ADMIN_GROUP_ID,
      message_thread_id: tid,
      text: meta.card,
      parse_mode: "HTML",
      reply_markup: getBtns(u.user_id, u.is_blocked)
    });
    await updUser(u.user_id, { user_info: { card_msg_id: card.message_id } }, env);
    api(env.BOT_TOKEN, "pinChatMessage", { chat_id: env.ADMIN_GROUP_ID, message_id: card.message_id, message_thread_id: tid }).catch(() => {});
    return card.message_id;
  } catch (e) {
    // 🚨 触发降级：如果因为隐私设置报错，直接拔掉【主页】按钮重发！
    try {
      const fallbackBtns = getBtns(u.user_id, u.is_blocked);
      // 移除惹祸的第一排 [👤 主页] 按钮
      fallbackBtns.inline_keyboard.shift(); 
      
      const card = await api(env.BOT_TOKEN, "sendMessage", {
        chat_id: env.ADMIN_GROUP_ID,
        message_thread_id: tid,
        text: meta.card,
        parse_mode: "HTML",
        reply_markup: fallbackBtns
      });
      await updUser(u.user_id, { user_info: { card_msg_id: card.message_id } }, env);
      api(env.BOT_TOKEN, "pinChatMessage", { chat_id: env.ADMIN_GROUP_ID, message_id: card.message_id, message_thread_id: tid }).catch(() => {});
      return card.message_id;
    } catch (fallbackErr) {
      return null;
    }
  }
}

// --- 13. 未读通知（聚合话题） ---
async function handleInbox(env, msg, u, tid, uMeta) {
  const lk = `inbox:${u.user_id}`;
  if (CACHE.locks.has(lk)) return;
  CACHE.locks.add(lk);
  setTimeout(() => CACHE.locks.delete(lk), 3000);

  let inboxId = await getCfg("unread_topic_id", env);
  if (!inboxId) {
    try {
      const t = await api(env.BOT_TOKEN, "createForumTopic", { chat_id: env.ADMIN_GROUP_ID, name: "🔔 未读消息" });
      inboxId = t.message_thread_id.toString();
      await setCfg("unread_topic_id", inboxId, env);
    } catch {
      return;
    }
  }

  const gid = env.ADMIN_GROUP_ID.toString().replace(/^-100/, "");
  const preview = msg.text ? (msg.text.length > 20 ? msg.text.substring(0, 20) + "..." : msg.text) : "[媒体消息]";
  const cardText = `<b>🔔 新消息</b>\n${uMeta.card}\n📝 <b>预览:</b> ${escapeHTML(preview)}`;
  const kb = {
    inline_keyboard: [[{ text: "🚀 直达回复", url: `https://t.me/c/${gid}/${tid}` }, { text: "✅ 已阅", callback_data: `inbox:del:${u.user_id}` }]]
  };

  // v3 (haiku idea): a card older than 40h is REPLACED, not edited in place.
  // Editing works at any age, but the card keeps ageing while it is edited, so it
  // eventually passes the 48h delete limit and the "已阅" button stops working.
  // Send a fresh card instead and best-effort delete the old one.
  if (u.user_info.inbox_msg_id && u.user_info.inbox_msg_date && Math.floor(Date.now() / 1000) - Number(u.user_info.inbox_msg_date) > INBOX_CARD_MAX_AGE_MS / 1000) {
    await safeDeleteMessage(env.BOT_TOKEN, env.ADMIN_GROUP_ID, u.user_info.inbox_msg_id, u.user_info.inbox_msg_date);
    await updUser(u.user_id, { user_info: { inbox_msg_id: null, inbox_msg_date: null } }, env);
    u.user_info.inbox_msg_id = null;
    u.user_info.inbox_msg_date = null;
  }

  try {
    if (u.user_info.inbox_msg_id) {
      try {
        await api(env.BOT_TOKEN, "editMessageText", {
          chat_id: env.ADMIN_GROUP_ID,
          message_id: u.user_info.inbox_msg_id,
          message_thread_id: inboxId,
          text: cardText,
          parse_mode: "HTML",
          reply_markup: kb
        });
        await updUser(u.user_id, { user_info: { last_notify: Date.now() } }, env);
        return;
      } catch (editErr) {
        // v2 (A): "message is not modified" means the card already has this content
        // — success, not a reason to send a duplicate card. Any other edit failure
        // (e.g. the card was deleted) falls through to sending a fresh card below.
        if (isNotModifiedError(editErr)) {
          await updUser(u.user_id, { user_info: { last_notify: Date.now() } }, env);
          return;
        }
      }
    }

    const nm = await api(env.BOT_TOKEN, "sendMessage", {
      chat_id: env.ADMIN_GROUP_ID,
      message_thread_id: inboxId,
      text: cardText,
      parse_mode: "HTML",
      reply_markup: kb
    });
    // v2 (A): store the card's Telegram date alongside its id, so the inbox:del:
    // handler can decide whether deleteMessage is even allowed (48h rule).
    await updUser(u.user_id, { user_info: { last_notify: Date.now(), inbox_msg_id: nm.message_id, inbox_msg_date: nm.date || Math.floor(Date.now() / 1000) } }, env);
  } catch (e) {
    // v2 (G): only a gone topic clears the stored inbox topic id — not any error
    // whose message happens to contain the substring "thread".
    if (isTopicGoneError(e)) await setCfg("unread_topic_id", "", env);
  }
}

// --- 14. 黑名单/备份 ---
async function manageBlacklist(env, u, tgUser, isBlocking) {
  let bid = await getCfg("blocked_topic_id", env);
  if (!bid && isBlocking) {
    try {
      const t = await api(env.BOT_TOKEN, "createForumTopic", { chat_id: env.ADMIN_GROUP_ID, name: "🚫 黑名单" });
      bid = t.message_thread_id.toString();
      await setCfg("blocked_topic_id", bid, env);
    } catch {
      return;
    }
  }
  if (!bid) return;

  if (isBlocking) {
    const meta = getUMeta(tgUser, u, Date.now() / 1000);
    const m = await api(env.BOT_TOKEN, "sendMessage", {
      chat_id: env.ADMIN_GROUP_ID,
      message_thread_id: bid,
      text: `<b>🚫 用户已屏蔽</b>\n${meta.card}`,
      parse_mode: "HTML",
      reply_markup: { inline_keyboard: [[{ text: "✅ 解除屏蔽", callback_data: `unblock:${u.user_id}` }]] }
    }).catch(() => {});
    if (m) await updUser(u.user_id, { user_info: { blacklist_msg_id: m.message_id, blacklist_msg_date: m.date || Math.floor(Date.now() / 1000) } }, env);
  } else {
    if (u.user_info.blacklist_msg_id) {
      // v2 (A): same 48h guard as the inbox card; a too-old / already-gone card is
      // not retried, the stored id is simply cleared.
      await safeDeleteMessage(env.BOT_TOKEN, env.ADMIN_GROUP_ID, u.user_info.blacklist_msg_id, u.user_info.blacklist_msg_date);
      await updUser(u.user_id, { user_info: { blacklist_msg_id: null, blacklist_msg_date: null } }, env);
    }
  }
}

async function handleBackup(msg, meta, env) {
  const bid = await getCfg("backup_group_id", env);
  if (!bid) return;
  try {
    await api(env.BOT_TOKEN, "copyMessage", { chat_id: bid, from_chat_id: msg.chat.id, message_id: msg.message_id });
  } catch {
    if (msg.text) api(env.BOT_TOKEN, "sendMessage", { chat_id: bid, text: `<b>备份</b> ${escapeHTML(meta.name)}:\n${escapeHTML(msg.text)}`, parse_mode: "HTML" }).catch(() => {});
  }
}

// --- 15. SVG 图形验证码 (restored verbatim from v3.71) ---
const _ri = (min, max) => Math.floor(Math.random() * (max - min + 1)) + min;

function generateImageCaptcha() {
  const templates = [
    () => { const a = _ri(1, 9), b = _ri(1, 9); return { q: `${a} + ${b} = ?`, ans: (a + b).toString() }; },
    () => { const a = _ri(3, 9), b = _ri(1, a - 1); return { q: `${a} - ${b} = ?`, ans: (a - b).toString() }; },
    () => { const a = _ri(2, 5), b = _ri(2, 5); return { q: `${a} × ${b} = ?`, ans: (a * b).toString() }; }
  ];
  const { q, ans } = templates[_ri(0, 2)]();
  return { svg: buildCaptchaSvg(q), answer: ans };
}

function buildCaptchaSvg(text) {
  const W = 200, H = 64;
  const enc = s => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

  // 干扰线
  let noise = "";
  for (let i = 0; i < 6; i++) {
    const c = `#${_ri(9, 13).toString(16)}${_ri(9, 13).toString(16)}${_ri(9, 13).toString(16)}`;
    noise += `<line x1="${_ri(0, W)}" y1="${_ri(0, H)}" x2="${_ri(0, W)}" y2="${_ri(0, H)}" stroke="${c}" stroke-width="1.2"/>`;
  }
  // 噪点
  for (let i = 0; i < 28; i++) {
    noise += `<circle cx="${_ri(0, W)}" cy="${_ri(0, H)}" r="1.3" fill="#c0c0c0"/>`;
  }
  // 字符（随机位置 + 旋转 + 颜色）
  const chars = [...text];
  const gap = Math.min(26, (W - 24) / chars.length);
  let texts = "";
  chars.forEach((c, i) => {
    const x = 12 + i * gap + _ri(-2, 2);
    const y = H / 2 + _ri(-5, 5);
    const rot = _ri(-14, 14);
    const sz = _ri(20, 26);
    const clr = ["#1a237e", "#1b5e20", "#b71c1c", "#4a148c", "#e65100"][i % 5];
    texts += `<text x="${x}" y="${y}" font-size="${sz}" fill="${clr}" transform="rotate(${rot},${x},${y})" font-family="Arial,sans-serif" font-weight="bold">${enc(c)}</text>`;
  });

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="${H}"><rect width="${W}" height="${H}" fill="#f7f7f7" rx="6"/>${noise}${texts}</svg>`;
}

// --- 15. Web 验证页（Mini App） ---
async function handleVerifyPage(url, env) {
  // v3.1 (haiku): uid must be digits only, otherwise 400. genNonce only
  // produces [0-9a-z] ((byte % 36).toString(36)), so stripping a nonce to
  // [a-zA-Z0-9] cannot break a legitimate nonce; it only stops junk being
  // embedded in the page or compared against the stored nonce.
  const uid = url.searchParams.get("user_id");
  const nonce = (url.searchParams.get("nonce") || "").replace(/[^a-zA-Z0-9]/g, "");
  if (uid && !/^\d+$/.test(uid)) return new Response("Bad Request", { status: 400 });
  const mode = await getCfg("captcha_mode", env);
  const siteKey = mode === "recaptcha" ? env.RECAPTCHA_SITE_KEY : env.TURNSTILE_SITE_KEY;
  const imgCaptchaOn = await getBool("enable_image_captcha", env);

  if (!uid) return new Response("Misconfigured", { status: 400 });
  if (!imgCaptchaOn && !siteKey) return new Response("Misconfigured", { status: 400 });

  // 生成图形验证码（需先校验 nonce 合法性，防止任意人刷写 DB）
  let captchaBlock = "";
  if (imgCaptchaOn) {
    const u = await getUser(uid, env);
    const savedNonce = (u.user_info?.verify_nonce || "").toString();
    const savedTs = Number(u.user_info?.verify_nonce_ts || 0);
    const expired = !savedTs || Date.now() - savedTs > VERIFY_NONCE_TTL_MS;
    if (!savedNonce || expired || nonce !== savedNonce) {
      return new Response("链接已失效，请重新发送 /start", {
        status: 400, headers: { "Content-Type": "text/plain;charset=utf-8" }
      });
    }
    const cap = generateImageCaptcha();
    await updUser(uid, { user_info: { img_captcha_ans: cap.answer, img_captcha_ts: Date.now() } }, env);

    // SVG → base64 作为 <img> src，避免直接拼 HTML
    const svgBytes = new TextEncoder().encode(cap.svg);
    let binary = "";
    for (const b of svgBytes) binary += String.fromCharCode(b);
    const captchaSvgB64 = btoa(binary);

    captchaBlock = `
      <div style="margin:12px 0">
        <img src="data:image/svg+xml;base64,${captchaSvgB64}" alt="验证码"
             style="border:1px solid #ddd;border-radius:6px;display:block;margin:0 auto;max-width:100%"/>
        <div style="text-align:center;margin-top:4px">
          <a href="/verify?user_id=${encodeURIComponent(uid)}&nonce=${encodeURIComponent(nonce)}"
             style="font-size:12px;color:#666;text-decoration:none">🔄 看不清？换一张</a>
        </div>
        <input id="imgAns" type="text" inputmode="numeric" maxlength="4"
               placeholder="请输入图中算式答案"
               style="width:100%;box-sizing:border-box;margin-top:8px;padding:8px 10px;
                      border:1px solid #ccc;border-radius:6px;font-size:16px;text-align:center"/>
      </div>`;
  }

  // 外部验证码 widget（Turnstile 或 reCAPTCHA）
  const needExternalCaptcha = !!siteKey;
  const script = mode === "recaptcha"
    ? "https://www.google.com/recaptcha/api.js"
    : "https://challenges.cloudflare.com/turnstile/v0/api.js";
  const divClass = mode === "recaptcha" ? "g-recaptcha" : "cf-turnstile";

  // 当图形验证码与外部验证码同时开启时：
  // Turnstile/reCAPTCHA 暂存 token，不直接提交；用户需手动点击"提交验证"
  let externalWidget;
  if (needExternalCaptcha && imgCaptchaOn) {
    // 两者同时开启：外部验证码完成后激活提交按钮
    externalWidget = `<script src="${script}" async defer><\/script>
       <div class="${divClass}" data-sitekey="${siteKey}" data-callback="onExternalDone"
            style="margin-top:8px;display:flex;justify-content:center"></div>
       <button id="submitBtn" onclick="S()" disabled
            style="width:100%;padding:10px;background:#2563eb;color:#fff;
                   border:none;border-radius:8px;font-size:16px;cursor:pointer;margin-top:12px;opacity:0.5">
            ✅ 提交验证（请先完成上方验证）</button>`;
  } else if (needExternalCaptcha) {
    // 仅外部验证码：完成即自动提交
    externalWidget = `<script src="${script}" async defer><\/script>
       <div class="${divClass}" data-sitekey="${siteKey}" data-callback="S"
            style="margin-top:8px;display:flex;justify-content:center"></div>`;
  } else {
    // 无外部验证码：直接显示提交按钮
    externalWidget = `<button onclick="S()"
         style="width:100%;padding:10px;background:#2563eb;color:#fff;
                border:none;border-radius:8px;font-size:16px;cursor:pointer;margin-top:12px">
         ✅ 提交验证</button>`;
  }

  const html = `<!DOCTYPE html><html><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<script src="https://telegram.org/js/telegram-web-app.js"><\/script>
<style>
*{box-sizing:border-box}
body{display:flex;justify-content:center;align-items:center;min-height:100vh;
     background:#fff;font-family:-apple-system,BlinkMacSystemFont,sans-serif;margin:0;padding:16px}
#c{text-align:center;padding:20px;background:#f5f5f5;border-radius:12px;
   width:100%;max-width:340px;box-shadow:0 1px 6px rgba(0,0,0,.08)}
h3{margin:0 0 16px;font-size:16px;color:#333}
#m{margin-top:10px;font-size:14px;min-height:20px}
</style>
</head><body>
<div id="c">
  <h3>🛡️ 安全验证</h3>
  ${captchaBlock}
  ${externalWidget}
  <div id="m"></div>
</div>
<script>
const tg = window.Telegram.WebApp; tg.ready();
const UI_USER_ID  = '${escapeHTML(uid)}';
const UI_NONCE    = '${escapeHTML(nonce)}';
const IMG_ON      = ${imgCaptchaOn ? "true" : "false"};
const EXTERNAL_ON = ${needExternalCaptcha ? "true" : "false"};
let _externalToken = '';

// 外部验证码完成回调（仅在两者同时开启时使用）
function onExternalDone(token) {
  _externalToken = token;
  const btn = document.getElementById('submitBtn');
  if (btn) {
    btn.disabled = false;
    btn.style.opacity = '1';
    btn.textContent = '✅ 提交验证';
  }
}

// 主提交函数
// - 仅外部验证码模式：data-callback="S" 自动传入 token
// - 仅图形验证码 / 手动按钮模式：onclick="S()" token 为 undefined，用 _externalToken
function S(token) {
  const finalToken = (token !== undefined && token !== null) ? token : _externalToken;

  if (IMG_ON) {
    const el  = document.getElementById('imgAns');
    const ans = el ? el.value.trim() : '';
    if (!ans) { document.getElementById('m').innerText = '⚠️ 请输入图形验证码答案'; return; }
  }

  if (EXTERNAL_ON && IMG_ON && !finalToken) {
    document.getElementById('m').innerText = '⚠️ 请先完成上方的人机验证';
    return;
  }

  document.getElementById('m').innerText = '验证中...';
  const initData  = tg.initData || '';
  const imgAnswer = IMG_ON ? ((document.getElementById('imgAns') || {}).value || '').trim() : '';

  fetch('/submit_token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token: finalToken, userId: UI_USER_ID, nonce: UI_NONCE, initData, imgAnswer })
  })
  .then(r => r.json())
  .then(d => {
    if (d.success) {
      document.getElementById('m').innerText = '✅ 验证通过！';
      setTimeout(() => { tg.close(); try { window.close(); } catch(e) {} }, 800);
    } else {
      document.getElementById('m').innerText = '❌ ' + (d.reason || '验证失败，请重试');
      // 图形验证码错误时清空输入框
      const el = document.getElementById('imgAns');
      if (el) el.value = '';
    }
  })
  .catch(() => { document.getElementById('m').innerText = '⚠️ 网络错误，请重试'; });
}
<\/script>
</body></html>`;

  return new Response(html, { headers: { "Content-Type": "text/html; charset=utf-8" } });
}

async function handleTokenSubmit(req, env, ctx) {
  try {
    const body = await req.json();
    const token     = body?.token;
    const uiUserId  = (body?.userId  || "").toString();
    const nonce     = (body?.nonce   || "").toString();
    const initData  = (body?.initData || "").toString();
    const imgAnswer = (body?.imgAnswer || "").toString().trim();
    const mode      = await getCfg("captcha_mode", env);

    // IP 级限流
    const rlPre = await checkSubmitRateLimit(req, env, ctx, "");
    if (!rlPre.allowed) throw new Error("Rate limited");

    // initData 验签
    if (!initData || initData.length < 20) throw new Error("Missing initData");
    const parsed = await verifyTelegramInitData(initData, env.BOT_TOKEN, 600);
    const uid = parsed?.userId?.toString();
    if (!uid) throw new Error("Missing uid");

    // uid 级限流
    const rlUid = await checkSubmitRateLimit(req, env, ctx, uid);
    if (!rlUid.allowed) throw new Error("Rate limited");

    if (uiUserId && uiUserId !== uid) throw new Error("uid mismatch");

    const u = await getUser(uid, env);

    // 屏蔽用户不允许验证推进
    if (u.is_blocked && !(await isAuthAdmin(uid, env))) throw new Error("blocked");

    // ✅ 图形验证码校验
    const imgCaptchaOn = await getBool("enable_image_captcha", env);
    if (imgCaptchaOn) {
      const storedAns = (u.user_info?.img_captcha_ans || "").toString().trim();
      const storedTs  = Number(u.user_info?.img_captcha_ts || 0);

      if (!storedAns || Date.now() - storedTs > IMG_CAPTCHA_TTL_MS) {
        return new Response(
          JSON.stringify({ success: false, reason: "图形验证码已过期，请关闭后重新点击验证按钮" }),
          { status: 400, headers: { "Content-Type": "application/json" } }
        );
      }
      if (!imgAnswer || imgAnswer !== storedAns) {
        return new Response(
          JSON.stringify({ success: false, reason: "图形验证码错误，请重新输入" }),
          { status: 400, headers: { "Content-Type": "application/json" } }
        );
      }
      // 用完即清，防重放
      await updUser(uid, { user_info: { img_captcha_ans: "", img_captcha_ts: 0 } }, env);
    }

    // nonce 校验
    const savedNonce = (u.user_info?.verify_nonce || "").toString();
    const savedTs    = Number(u.user_info?.verify_nonce_ts || 0);
    const now        = Date.now();
    const expired    = !savedTs || now - savedTs > VERIFY_NONCE_TTL_MS;

    if (u.user_state === "verified") {
      return new Response(JSON.stringify({ success: true }), { headers: { "Content-Type": "application/json" } });
    }

    const vOn = await getBool("enable_verify", env);
    // v3.2 (patch 2, haiku v3.73): the nonce is ALWAYS checked, and the external
    // captcha is required when enable_verify is on OR the user was sent to the
    // web page by CAS / emoji_then_turnstile (need_turnstile). v3.1 checked both
    // only when enable_verify was on, so with verification fully off a POST
    // carrying the user's own initData verified them. SVG-only setups are
    // unaffected: the external check still only runs when it is actually needed.
    const needExternal = vOn || u.user_info?.need_turnstile === true;
    if (!nonce || !savedNonce || expired || nonce !== savedNonce) throw new Error("nonce invalid");
    await updUser(uid, { user_info: { verify_nonce: "", verify_nonce_ts: 0 } }, env);

    // 外部 CAPTCHA 验证（Turnstile / reCAPTCHA）
    if (needExternal) {
      const verifyUrl = mode === "recaptcha"
        ? "https://www.google.com/recaptcha/api/siteverify"
        : "https://challenges.cloudflare.com/turnstile/v0/siteverify";
      const params = mode === "recaptcha"
        ? new URLSearchParams({ secret: env.RECAPTCHA_SECRET_KEY, response: token })
        : JSON.stringify({ secret: env.TURNSTILE_SECRET_KEY, response: token });
      const headers = mode === "recaptcha"
        ? { "Content-Type": "application/x-www-form-urlencoded" }
        : { "Content-Type": "application/json" };
      const r = await fetch(verifyUrl, { method: "POST", headers, body: params });
      const d = await r.json();
      if (!d.success) throw new Error("Token Invalid");
    }
    // v3.2: clear the escalation flag once the user has passed the web page.
    // (mergeUserInfo stores null in user_info_json; the needExternal check above
    // tests === true, so null counts as cleared.)
    if (u.user_info?.need_turnstile) await updUser(uid, { user_info: { need_turnstile: null } }, env);

    // 更新用户信息
    try {
      if (parsed?.userObj) {
        const nm = ((parsed.userObj.first_name || "") + " " + (parsed.userObj.last_name || "")).trim() || (parsed.userObj.first_name || "");
        const patch = {};
        if (nm) patch.name = nm;
        if (parsed.userObj.username) patch.username = parsed.userObj.username.toString();
        if (parsed.authDate) patch.join_date = parsed.authDate;
        if (Object.keys(patch).length) await updUser(uid, { user_info: patch }, env);
      }
    } catch {}

    const qaOn = await getBool("enable_qa_verify", env);
    if (qaOn) {
      await updUser(uid, { user_state: "pending_verification" }, env);
      await api(env.BOT_TOKEN, "sendMessage", { chat_id: uid, text: "✅ 验证通过！\n请继续回答：\n" + (await getCfg("verif_q", env)) });
    } else {
      await updUser(uid, { user_state: "verified", user_info: { verified_at: Math.floor(Date.now() / 1000) } }, env);
      await api(env.BOT_TOKEN, "sendMessage", { chat_id: uid, text: "✅ 验证通过！\n请直接发送消息以联系管理员。" });
    }

    return new Response(JSON.stringify({ success: true }), { headers: { "Content-Type": "application/json" } });
  } catch {
    return new Response(JSON.stringify({ success: false }), { status: 400, headers: { "Content-Type": "application/json" } });
  }
}

// QA 验证
async function verifyAnswer(id, ans, env) {
  if (ans.trim() === (await getCfg("verif_a", env)).trim()) {
    await updUser(id, { user_state: "verified", user_info: { verified_at: Math.floor(Date.now() / 1000) } }, env);
    await api(env.BOT_TOKEN, "sendMessage", { chat_id: id, text: "✅ 验证通过！\n请直接发送消息以联系管理员。" });
  } else {
    await api(env.BOT_TOKEN, "sendMessage", { chat_id: id, text: "❌ 错误" });
  }
}

// --- 16. initData 验签 ---
async function verifyTelegramInitData(initData, botToken, maxAgeSec) {
  const params = new URLSearchParams(initData);
  const hash = params.get("hash") || "";
  if (!hash) throw new Error("missing hash");

  const authDateStr = params.get("auth_date") || "";
  const authDate = parseInt(authDateStr, 10);
  if (!authDate || !Number.isFinite(authDate)) throw new Error("missing auth_date");

  const nowSec = Math.floor(Date.now() / 1000);
  if (maxAgeSec && nowSec - authDate > maxAgeSec) throw new Error("expired");

  const pairs = [];
  for (const [k, v] of params.entries()) {
    if (k === "hash") continue;
    pairs.push([k, v]);
  }
  pairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const dataCheckString = pairs.map(([k, v]) => `${k}=${v}`).join("\n");

  const secretKey = await hmacSha256Bytes(strToBytes("WebAppData"), strToBytes(botToken));
  const calc = await hmacSha256Bytes(secretKey, strToBytes(dataCheckString));
  const calcHex = bytesToHex(calc);

  if (!timingSafeEqualHex(calcHex, hash)) throw new Error("hash mismatch");

  const userJson = params.get("user");
  let userId = "";
  let userObj = null;
  try {
    if (userJson) {
      userObj = JSON.parse(userJson);
      if (userObj && (userObj.id || userObj.id === 0)) userId = userObj.id.toString();
    }
  } catch {}

  return { userId, authDate, userObj };
}

function strToBytes(s) {
  return new TextEncoder().encode(s);
}
async function hmacSha256Bytes(keyBytes, dataBytes) {
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, dataBytes);
  return new Uint8Array(sig);
}
function bytesToHex(u8) {
  let out = "";
  for (const b of u8) out += b.toString(16).padStart(2, "0");
  return out;
}
function timingSafeEqualHex(a, b) {
  const aa = (a || "").toLowerCase();
  const bb = (b || "").toLowerCase();
  if (aa.length !== bb.length) return false;
  let r = 0;
  for (let i = 0; i < aa.length; i++) r |= aa.charCodeAt(i) ^ bb.charCodeAt(i);
  return r === 0;
}
function timingSafeEqualStr(a, b) {
  const aa = (a || "").toString();
  const bb = (b || "").toString();
  if (aa.length !== bb.length) return false;
  let r = 0;
  for (let i = 0; i < aa.length; i++) r |= aa.charCodeAt(i) ^ bb.charCodeAt(i);
  return r === 0;
}

// --- 17. 辅助函数 ---
const getBool = async (k, e) => (await getCfg(k, e)) === "true";
const getJsonCfg = async (k, e) => safeParse(await getCfg(k, e), []);

function escapeHTML(t) {
  return (t || "")
    .toString()
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

// v2 (J): build a callback_data value and enforce the Telegram 64-byte limit.
// NEVER pass a raw user value (keyword, username, ...) here — pass a short index/id
// and resolve it server-side. Returns the string, or null if it would be too long
// (callers must then not send the button, or fall back to an index).
function cbData(str) {
  const v = String(str || "");
  const bytes = new TextEncoder().encode(v).length;
  if (bytes < 1 || bytes > CB_DATA_MAX_BYTES) { console.warn("callback_data too long, dropped:", bytes, "bytes"); return null; }
  return v;
}
// v2 (A): delete a message only if it is young enough.
// Telegram Bot API: "A message can only be deleted if it was sent less than 48 hours
// ago." dateSec is the message's Telegram date (seconds, from callback_query.message
// or from the sendMessage result). If the message is too old, do NOT call
// deleteMessage (it would fail) — return {skipped:"too_old"} so the caller clears the
// stored message id instead of retrying it forever. If the date is unknown, attempt
// the delete once; a "not found / can't be deleted" failure is swallowed here and
// reported as {failed} so the caller can clear the stored id.
async function safeDeleteMessage(token, chatId, messageId, dateSec) {
  if (!messageId) return { skipped: "no_id" };
  if (dateSec) {
    const ageSec = Math.floor(Date.now() / 1000) - Number(dateSec);
    if (ageSec > DELETE_MAX_AGE_SEC) {
      console.warn("safeDeleteMessage: message too old to delete, age_s=", ageSec, "message_id=", messageId);
      return { skipped: "too_old", ageSec };
    }
  }
  try {
    await api(token, "deleteMessage", { chat_id: chatId, message_id: messageId });
    return { ok: true };
  } catch (e) {
    const m = (e && e.message) || "";
    // "message to delete not found" / "message can't be deleted" (400): the message
    // is already gone or un-deletable; treat as done, do not retry, clear the id.
    if (/not found|can.t be deleted|MESSAGE_TO_DELETE_NOT_FOUND|MESSAGE_CANT_BE_DELETED/i.test(m)) {
      console.warn("safeDeleteMessage: already gone / not deletable:", m);
      return { failed: "gone", error: m };
    }
    console.warn("safeDeleteMessage failed:", m);
    return { failed: "error", error: m };
  }
}
// v2: "message is not modified" (400) is not a failure — the card already has this
// content. Callers that edit a card should treat it as success, not send a duplicate.
function isNotModifiedError(e) {
  const m = (e && e.message) || "";
  return /message is not modified|MESSAGE_IS_NOT_MODIFIED/i.test(m);
}
// v2 (G): only this exact error means "the forum topic was deleted, recreate it".
// "chat not found" (admin group deleted / bot removed) must NOT clear topic_id —
// recreating the topic would fail the same way, and the topic itself is not the
// problem. "message not found" (the original message was deleted) must not clear it
// either — the topic still exists.
function isTopicGoneError(e) {
  const m = (e && e.message) || "";
  return /message thread not found|MESSAGE_THREAD_NOT_FOUND/i.test(m);
}

function escapeRegExpLiteral(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
// v3.8 (review #1): "re:<pattern>" => RegExp only (prefix stripped, reject
// guards apply). Anything else is a LITERAL substring in safeRegexTest
// (case-insensitive) — no regex fallback. v3.1's literal-first-then-regex let
// plain keywords that happen to be valid regex also match via regex when the
// literal did not hit ("." matched everything, "[VIP]" matched any V/I/P,
// "a.b" matched "axb"); that fallback is removed. Old regex keywords without
// a "re:" prefix now match literally only — add "re:" to keep regex behaviour.
// keywordToRegExp only compiles the explicit re: form; the literal step lives
// in safeRegexTest so both call sites (raw and normalised text) share it.
function keywordToRegExp(pattern) {
  const p = (pattern || "").toString().trim();
  if (!p || !p.startsWith("re:")) return null;
  const raw = p.slice(3);
  if (!raw || raw.length > REGEX_MAX_PATTERN_LEN) return null;
  for (const re of REGEX_REJECT_PATTERNS) if (re.test(raw)) return null;
  try { return new RegExp(raw, "i"); } catch { return null; }
}

// Pre-compiled RegExp cached 60s (no "g" flag: a cached /g regex keeps lastIndex
// and flips .test()). Shared by the re: path in safeRegexTest (v3.8: the
// regex fallback for plain keywords is gone, so only re: reaches here).
function cachedRegexTest(re, text) {
  const now = Date.now();
  const cacheKey = re.source + "\0" + re.flags;
  let hit = REGEX_CACHE.get(cacheKey);
  if (!hit || now - hit.ts > REGEX_CACHE_TTL_MS) {
    hit = { re, ts: now };
    if (REGEX_CACHE.size > 500) REGEX_CACHE.clear();
    REGEX_CACHE.set(cacheKey, hit);
  }
  return hit.re.test(text);
}

function safeRegexTest(pattern, text) {
  try {
    if (!pattern || typeof pattern !== "string") return false;
    const p = pattern.trim();
    if (!p || p.length > REGEX_MAX_PATTERN_LEN) return false;

    const t = (text || "").toString();
    const t2 = t.length > REGEX_MAX_TEXT_LEN ? t.slice(0, REGEX_MAX_TEXT_LEN) : t;

    // v3.8 (review #1): non-"re:" keywords are LITERAL-ONLY. The v3.1
    // literal-first-then-regex fallback is removed: it made "." / "$" / "^" /
    // "|" match every message, "[VIP]" match any V/I/P ("hi", "please"), and
    // "a.b" match "axb". Only an explicit "re:" prefix takes the regex path
    // (keywordToRegExp + reject guards); anything else is a case-insensitive
    // literal substring check and nothing more. "C++" still works — it hits
    // literally, and its regex form was never valid anyway.
    if (p.startsWith("re:")) {
      const re = keywordToRegExp(p);
      if (!re) return false;
      return cachedRegexTest(re, t2);
    }
    return t2.toLowerCase().includes(p.toLowerCase());
  } catch {
    return false;
  }
}

// v3.8 (review #1 + #5a): single keyword-matching entry point for both call
// sites (block_keywords in runMessageFilters, keyword_responses in
// handleVerifiedMsg). The KEYWORD is never normalised — normalising it turned
// "a*b" into "ab" and blocked "cab". Only the message is normalised.
//   - "re:" keywords: regex-only, the pattern is never normalised (applied
//     to the raw text and to the normalised text, as before).
//   - plain keywords: literal-only (no regex fallback in safeRegexTest),
//     checked against the raw text and against the normalised text with
//     spaces stripped — normalizeText keeps a single space, so without
//     stripping, a space-split "加 群" would evade "加群".
function keywordHit(kw, text, normText) {
  const raw = (kw && typeof kw === "object") ? (kw.value ?? kw.keywords ?? "") : kw;
  if (!raw || typeof raw !== "string") return false;
  const p = raw.trim();
  if (!p) return false;
  if (p.startsWith("re:")) return safeRegexTest(p, text) || safeRegexTest(p, normText);
  const kwLower = p.toLowerCase();
  if ((text || "").toString().toLowerCase().includes(kwLower)) return true;
  const normFlat = (normText || "").toString().replace(/\s+/g, "");
  return normFlat.includes(kwLower);
}


// ============ NEW (optimized merge): deobfuscation / URL scan / CAS / inline verify / hold ============
// Lightweight deobfuscation, Rose-portable subset.
// NOTE: this is NOT full Traditional->Simplified conversion and NOT full homoglyph folding
// (Rose's TRAD_TO_SIMP_MAP / HOMOGLYPH_MAP are large tables, out of scope for a single file).
// It covers the common ad tricks: fullwidth, zero-width, separators between chars.
function normalizeText(raw) {
  let s = (raw || "").toString().normalize("NFKC");
  s = s.replace(/[\u200B-\u200D\uFEFF]/g, "").replace(/[\uFE00-\uFE0F]/g, "");
  s = s.replace(/([一-鿿A-Za-z0-9])[・．·•\/_~*\-]+(?=[一-鿿A-Za-z0-9])/g, "$1");
  return s.toLowerCase().replace(/\s+/g, " ").trim();
}

// Simplified Rose scanMessageUrls: url/text_link entities + http(s):// / www. / t.me/ in raw text.
function scanMessageUrls(msg, allowDomains = []) {
  const allow = new Set((Array.isArray(allowDomains) ? allowDomains : []).map(d => String(d).toLowerCase()));
  const isAllowed = host => { host = String(host || "").toLowerCase(); for (const d of allow) if (host === d || host.endsWith("." + d)) return true; return false; };
  const urls = [];
  const push = raw => {
    const r = String(raw || "").trim().replace(/[),.;!?，。！？；：】）"'`>]+$/, "");
    if (!r) return;
    try { const u = new URL(/^https?:\/\//i.test(r) ? r : "https://" + r); if (!isAllowed(u.hostname)) urls.push({ raw: r, host: u.hostname }); }
    catch { urls.push({ raw: r, host: "" }); }
  };
  const text = msg.text || msg.caption || "";
  for (const e of [...(msg.entities || []), ...(msg.caption_entities || [])]) {
    if (e.type === "text_link" && e.url) push(e.url);
    else if (e.type === "url" && typeof e.offset === "number") push(text.slice(e.offset, e.offset + e.length));
  }
  for (const m of text.match(/(?:https?:\/\/|www\.|t\.me\/)[^\s<>\"]+/gi) || []) push(m);
  return { urls, hasAnyLink: urls.length > 0, hasUnallowedLink: urls.length > 0 };
}

// CAS blacklist (Rose checkCasBlacklist, D1 cache instead of KV). FAIL-OPEN on any error/timeout.
// Runs only on first /start for a new user, not per message. api.cas.chat: data.ok === true = listed spammer.
async function checkCasBlacklist(userId, env) {
  const uid = String(userId || "");
  if (!/^\d+$/.test(uid)) return { isSpammer: false, cached: false };
  try {
    const row = await sql(env, "SELECT is_spammer, checked_at FROM cas_cache WHERE user_id = ?", uid, "first");
    if (row && Date.now() - Number(row.checked_at || 0) < CAS_CACHE_TTL_MS) return { isSpammer: !!row.is_spammer, cached: true };
  } catch {}
  try {
    const r = await fetch(`https://api.cas.chat/check?user_id=${encodeURIComponent(uid)}`, { headers: { Accept: "application/json" }, signal: AbortSignal.timeout(CAS_TIMEOUT_MS) });
    if (!r.ok) return { isSpammer: false, cached: false };
    const d = await r.json().catch(() => null);
    const isSpammer = Boolean(d && d.ok === true);
    try { await sql(env, "INSERT OR REPLACE INTO cas_cache (user_id, is_spammer, checked_at) VALUES (?,?,?)", [uid, isSpammer ? 1 : 0, Date.now()]); } catch {}
    return { isSpammer, cached: false, offenses: d?.result?.offenses || 0 };
  } catch { return { isSpammer: false, cached: false, error: "timeout/error (fail-open)" }; }
}

function shuffleArr(a) { const c = [...a]; for (let i = c.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [c[i], c[j]] = [c[j], c[i]]; } return c; }
function randInt(n) { const b = new Uint32Array(1); crypto.getRandomValues(b); return b[0] % n; }
function withTrap(rows, verifyId) { return [...rows, [{ text: HONEYPOT_BUTTON_TEXT, callback_data: `v:${verifyId}:trap` }]]; }

// Rose generateInlineChallenge, portable subset: emoji odd-one-out / semantic pick (3x3) or quiz (2x2).
// Correct index is returned to the caller and stored server-side in D1, NEVER in callback_data.
function generateInlineChallenge(mode, verifyId) {
  if (mode === "quiz") {
    const q = LOCAL_QUESTIONS[randInt(LOCAL_QUESTIONS.length)];
    const options = shuffleArr([q.ok, ...q.bad]);
    const correctIndex = options.indexOf(q.ok);
    return { kind: "quiz", correctIndex, promptHtml: `🛡️ <b>首次联系需要简单人机验证</b>\n\n请问：<b>${escapeHTML(q.q)}</b>\n\n<i>验证通过后消息将自动送达。</i>`, keyboard: withTrap([options.slice(0, 2).map((o, i) => ({ text: o, callback_data: `v:${verifyId}:${i}` })), options.slice(2, 4).map((o, i) => ({ text: o, callback_data: `v:${verifyId}:${i + 2}` }))], verifyId) };
  }
  if (randInt(2) === 0) {
    const [common, odd] = ODD_ONE_PAIRS[randInt(ODD_ONE_PAIRS.length)];
    const correctIndex = randInt(9);
    const cells = Array.from({ length: 9 }, (_, i) => (i === correctIndex ? odd : common));
    return { kind: "emoji", correctIndex, promptHtml: `🎯 <b>极速人机验证（找不同）</b>\n\n请点击下方 <b>唯一不同</b> 的那个图标 👇`, keyboard: withTrap([0, 3, 6].map(s => cells.slice(s, s + 3).map((icon, o) => ({ text: icon, callback_data: `v:${verifyId}:${s + o}` }))), verifyId) };
  }
  const picked = shuffleArr(EMOJI_ITEMS).slice(0, 9);
  const correctIndex = randInt(9);
  const target = picked[correctIndex];
  return { kind: "emoji", correctIndex, promptHtml: `🎯 <b>极速人机验证（图标点选）</b>\n\n请点击下方表示「<b>${escapeHTML(target.label)}</b>」的图标 👇`, keyboard: withTrap([0, 3, 6].map(s => picked.slice(s, s + 3).map((it, o) => ({ text: it.icon, callback_data: `v:${verifyId}:${s + o}` }))), verifyId) };
}

// Rose generateStickerChallenge, data model only: needs config sticker_challenges JSON.
// No sticker-collection UI (that needs Rose's Mini App panel); empty list => fall back to emoji.
function generateStickerChallenge(stickerChallenges, verifyId) {
  const valid = (stickerChallenges || []).filter(c => c && c.fileId && c.question && c.answer && Array.isArray(c.wrong) && c.wrong.length > 0);
  if (!valid.length) return null;
  const chosen = valid[randInt(valid.length)];
  const options = shuffleArr([chosen.answer, ...chosen.wrong.slice(0, 3)]);
  const rows = [];
  for (let i = 0; i < options.length; i += 2) rows.push(options.slice(i, i + 2).map((o, o2) => ({ text: o, callback_data: `v:${verifyId}:${i + o2}` })));
  return { kind: "sticker_quiz", challengeId: chosen.id || chosen.fileId, fileId: chosen.fileId, correctIndex: options.indexOf(chosen.answer), promptHtml: `🎭 <b>趣味表情包人机验证</b>\n\n看上面的表情包，回答：<b>${escapeHTML(chosen.question)}</b>`, keyboard: withTrap(rows, verifyId) };
}

async function sendInlineChallenge(id, msg, env, mode) {
  const uid = id.toString();
  const stickerList = await getJsonCfg("sticker_challenges", env);
  const verifyId = genNonce(16);
  let chal = null, stickerFileId = null;
  if (Array.isArray(stickerList) && stickerList.length) { chal = generateStickerChallenge(stickerList, verifyId); if (chal) stickerFileId = chal.fileId; }
  if (!chal) chal = generateInlineChallenge(mode === "quiz" ? "quiz" : "emoji", verifyId);
  const now = Date.now();
  // v2: DELETE + INSERT in one batch() so two concurrent /start calls cannot leave
  // two live challenges for the same user (the old code had a gap between them).
  await env.TG_BOT_DB.batch([
    env.TG_BOT_DB.prepare("DELETE FROM verify_challenges WHERE user_id = ?").bind(uid),
    env.TG_BOT_DB.prepare("INSERT INTO verify_challenges (verify_id, user_id, mode, correct_index, attempts, expires_at, created_at) VALUES (?,?,?,?,0,?,?)").bind(verifyId, uid, chal.kind || mode, chal.correctIndex, now + VERIFY_CHALLENGE_TTL_MS, now)
  ]);
  await updUser(uid, { user_state: "pending_inline" }, env);
  let stickerMsgId = null;
  if (stickerFileId) { try { const s = await api(env.BOT_TOKEN, "sendSticker", { chat_id: uid, sticker: stickerFileId }); stickerMsgId = s?.message_id; } catch {} }
  const sent = await api(env.BOT_TOKEN, "sendMessage", { chat_id: uid, text: chal.promptHtml, parse_mode: "HTML", ...(stickerMsgId ? { reply_to_message_id: stickerMsgId } : {}), reply_markup: { inline_keyboard: chal.keyboard } });
  if (sent?.message_id) await updUser(uid, { user_info: { challenge_msg_id: sent.message_id } }, env);
  return sent;
}

// v3.2 (patch 1, haiku v3.73 sendManualHold, copied verbatim): hold a CAS-hit
// user for manual review. The distinct pending_manual state (not "new") is
// what keeps the user held: sendStart re-issues this notice on /start, and
// handlePrivate drops the user's other messages until an admin /reset sets
// user_state back to "new".
async function sendManualHold(id, env) {
  await updUser(id.toString(), { user_state: "pending_manual" }, env);
  return api(env.BOT_TOKEN, "sendMessage", { chat_id: id, text: "🛡️ 您的账号命中了公开反垃圾名单，需要管理员人工审核，请稍等。" });
}

// Turnstile WebApp challenge, extracted so emoji_then_turnstile escalation can reuse it.
async function sendTurnstileChallenge(id, env, { requireExternal = true } = {}) {
  const url = (env.WORKER_URL || "").replace(/\/$/, "");
  if (!url) return false;
  // v3.2 (patch 2d, haiku v3.73): when the caller requires a real external
  // captcha (CAS hit / inline escalation), do not hand out a dead link if no
  // site key is configured — return false so the caller can fall back instead.
  // (Default requireExternal matches haiku; the plain web-verify branch in
  // sendStart does not call this function, it builds its own link, so SVG-only
  // setups are unaffected.)
  const mode = await getCfg("captcha_mode", env);
  const hasSiteKey = !!(mode === "recaptcha" ? env.RECAPTCHA_SITE_KEY : env.TURNSTILE_SITE_KEY);
  if (requireExternal && !hasSiteKey) return false;
  const nonce = genNonce(24);
  await updUser(id.toString(), { user_state: "pending_turnstile", user_info: { verify_nonce: nonce, verify_nonce_ts: Date.now(), need_turnstile: requireExternal ? true : null } }, env);
  await api(env.BOT_TOKEN, "sendMessage", { chat_id: id.toString(), text: "🛡️ <b>安全验证</b>\n请点击下方按钮完成人机验证以继续。", parse_mode: "HTML", reply_markup: { inline_keyboard: [[{ text: "点击进行验证", web_app: { url: `${url}/verify?user_id=${encodeURIComponent(id.toString())}&nonce=${encodeURIComponent(nonce)}` } }]] } });
  return true;
}

async function handleInlineVerifyCallback(cb, env) {
  const { data, message: msg, from } = cb;
  const parts = (data || "").split(":");
  const verifyId = parts[1] || "";
  const pick = parts[2] || "";
  const uid = from.id.toString();
  const answer = (text, alert = false) => api(env.BOT_TOKEN, "answerCallbackQuery", { callback_query_id: cb.id, text, show_alert: alert }).catch(() => {});
  const chal = await sql(env, "SELECT * FROM verify_challenges WHERE verify_id = ?", verifyId, "first");
  if (!chal || chal.user_id !== uid) return answer("这不是你的验证", true);
  if (Date.now() > Number(chal.expires_at || 0)) {
    await sql(env, "DELETE FROM verify_challenges WHERE verify_id = ?", verifyId);
    await updUser(uid, { user_state: "new" }, env);
    return answer("验证已过期，请发送 /start 重新验证", true);
  }
  // Honeypot trap: clicking it = instant block. Claim the challenge atomically
  // (DELETE ... WHERE verify_id=? returning changes) so a double-click / replay
  // cannot block the user twice or re-trigger the blacklist entry.
  if (pick === "trap") {
    const del = await sql(env, "DELETE FROM verify_challenges WHERE verify_id = ?", verifyId);
    if ((del?.meta?.changes ?? del?.changes ?? 0) === 0) return answer("该验证已处理", true);
    const max = parseInt(await getCfg("block_threshold", env), 10) || 5;
    await updUser(uid, { is_blocked: true, block_count: max, user_state: "new" }, env);
    const u = await getUser(uid, env);
    await manageBlacklist(env, u, from, true).catch(() => {});
    if (msg) api(env.BOT_TOKEN, "editMessageText", { chat_id: msg.chat.id, message_id: msg.message_id, text: "🚫 检测到脚本行为，已屏蔽。" }).catch(() => {});
    return answer("已屏蔽", true);
  }
  const idx = parseInt(pick, 10);
  if (Number.isNaN(idx)) return answer("无效选择", true);
  // v2 (E): ATOMIC attempt claim — a single statement, no read-then-write.
  // UPDATE ... SET attempts = attempts + 1 WHERE verify_id=? AND attempts < 3
  // RETURNING attempts, correct_index, mode
  // SQLite RETURNING is supported by D1. Two concurrent clicks both execute this
  // statement, but only one can observe a given attempts value: the second sees
  // attempts=3, gets no row back, and is locked out. The old code read
  // chal.attempts, added 1 in JS, then UPDATE ... SET attempts=? — two concurrent
  // callbacks could both read 2, both write 3, and both pass the limit check.
  const claimed = await sql(env,
    "UPDATE verify_challenges SET attempts = attempts + 1 WHERE verify_id = ? AND attempts < ? RETURNING attempts, correct_index, mode",
    [verifyId, VERIFY_MAX_ATTEMPTS], "first");
  if (!claimed) {
    // Already at the limit (a concurrent click won the last attempt): lock out.
    await sql(env, "DELETE FROM verify_challenges WHERE verify_id = ?", verifyId);
    await updUser(uid, { user_state: "new", user_info: { verify_lock_until: Date.now() + VERIFY_LOCK_MS } }, env);
    if (msg) api(env.BOT_TOKEN, "editMessageText", { chat_id: msg.chat.id, message_id: msg.message_id, text: "⏳ 验证失败次数过多，请于 10 分钟后再发送 /start 重试。" }).catch(() => {});
    return answer("失败次数过多，10 分钟后再试", true);
  }
  const attempts = Number(claimed.attempts || 0);
  const correctIndex = Number(claimed.correct_index);
  const chalMode = claimed.mode || chal.mode;
  if (idx === correctIndex) {
    await sql(env, "DELETE FROM verify_challenges WHERE verify_id = ?", verifyId);
    await updUser(uid, { user_state: "verified", user_info: { verified_at: Math.floor(Date.now() / 1000) } }, env);
    if (msg) api(env.BOT_TOKEN, "editMessageText", { chat_id: msg.chat.id, message_id: msg.message_id, text: "✅ 验证通过！\n请直接发送消息以联系管理员。" }).catch(() => {});
    return answer("✅ 验证通过");
  }
  const mode = (await getCfg("verify_mode", env) || "turnstile").toString();
  const isEscalatingMode = mode === "emoji_then_turnstile";
  if (attempts >= VERIFY_MAX_ATTEMPTS || (isEscalatingMode && attempts >= VERIFY_ESCALATE_AFTER)) {
    await sql(env, "DELETE FROM verify_challenges WHERE verify_id = ?", verifyId);
    if (isEscalatingMode && attempts < VERIFY_MAX_ATTEMPTS) {
      // v3.2 (patch 3d, haiku v3.73): only announce the upgrade when a real
      // challenge was actually sent. Without a site key sendTurnstileChallenge
      // returns false and we fall through to the lock-out below instead of
      // handing the user a dead /verify link that only shows "Misconfigured".
      if (await sendTurnstileChallenge(uid, env, { requireExternal: true })) {
        if (msg) api(env.BOT_TOKEN, "editMessageText", { chat_id: msg.chat.id, message_id: msg.message_id, text: "⚠️ 验证失败已达 2 次，已升级为网页人机验证，请点击下方按钮完成。" }).catch(() => {});
        return answer("已升级为网页验证", true);
      }
    }
    await updUser(uid, { user_state: "new", user_info: { verify_lock_until: Date.now() + VERIFY_LOCK_MS } }, env);
    if (msg) api(env.BOT_TOKEN, "editMessageText", { chat_id: msg.chat.id, message_id: msg.message_id, text: "⏳ 验证失败次数过多，请于 10 分钟后再发送 /start 重试。" }).catch(() => {});
    return answer("失败次数过多，10 分钟后再试", true);
  }
  // attempts was already atomically incremented above; rotating the challenge only
  // changes correct_index/mode for the NEXT attempt, so a second UPDATE here is safe.
  const newChal = generateInlineChallenge(chalMode === "quiz" ? "quiz" : "emoji", verifyId);
  await sql(env, "UPDATE verify_challenges SET correct_index = ?, mode = ? WHERE verify_id = ?", [newChal.correctIndex, newChal.kind || chalMode, verifyId]);
  if (msg) api(env.BOT_TOKEN, "editMessageText", { chat_id: msg.chat.id, message_id: msg.message_id, text: newChal.promptHtml + `\n\n<i>已错 ${attempts} 次，还剩 ${VERIFY_MAX_ATTEMPTS - attempts} 次机会。</i>`, parse_mode: "HTML", reply_markup: { inline_keyboard: newChal.keyboard } }).catch(() => {});
  return answer(`❌ 错误，还剩 ${VERIFY_MAX_ATTEMPTS - attempts} 次`);
}

// Simplified first-link hold (Rose hold-box UI replaced by topic buttons).
// Holds only if: message has an unallowed external URL AND user has <3 messages total
// (messages table count) AND not verified >30 days. Returns true if held (do not forward).
async function maybeHoldFirstLink(msg, u, env) {
  const text = msg.text || msg.caption || "";
  if (!text) return false;
  const allow = await getJsonCfg("allow_domains", env);
  const scan = scanMessageUrls(msg, allow);
  if (!scan.hasUnallowedLink) return false;
  const joinDate = Number(u.user_info?.join_date || u.user_info?.verified_at || 0);
  if (joinDate && Date.now() / 1000 - joinDate > TRUSTED_VERIFIED_DAYS * 86400) return false;
  // v3.8 (review #2): trust is a per-user flag, not a message count. Counting
  // all messages let a spammer send 3 plain texts and then link freely.
  // link_ok is set when a held link is released by an admin or when a link is
  // relayed normally (see handleSpamHoldCallback / relayToTopic). It lives in
  // user_info JSON — no D1 migration. Users without the flag get their next
  // link held once, then trusted after release: one-time friction.
  if (u.user_info?.link_ok === true) return false;
  // v3.8 (review #5b): editing an already-held message must not create a
  // second hold. If a live hold exists for this user+message, the admin
  // notice is already there — report held without inserting or re-notifying.
  try {
    const existing = await sql(env, "SELECT id FROM spam_holds WHERE user_id = ? AND message_id = ? AND status = 'held'", [u.user_id, String(msg.message_id)], "first");
    if (existing) return true;
  } catch {}
  const holdId = genNonce(12);
  const reason = `首条外链 (${scan.urls[0]?.host || "external"})`;
  await sql(env, "INSERT INTO spam_holds (id, user_id, message_id, text, reason, status, created_at) VALUES (?,?,?,?,?,'held',?)", [holdId, u.user_id, String(msg.message_id), text.slice(0, 1000), reason, Date.now()]);
  const notice = `⏳ <b>首条外链待审核</b>\n👤 ${escapeHTML(u.user_info?.name || u.user_id)} (<code>${escapeHTML(u.user_id)}</code>)\n🔗 ${escapeHTML(scan.urls[0]?.host || "external")}\n📝 ${escapeHTML(text.slice(0, 200))}`;
  const kb = { inline_keyboard: [[{ text: "✅ 放行", callback_data: `release:${holdId}` }, { text: "🚫 拒绝并计 1 次", callback_data: `reject:${holdId}` }]] };
  try {
    if (u.topic_id) await api(env.BOT_TOKEN, "sendMessage", { chat_id: env.ADMIN_GROUP_ID, message_thread_id: u.topic_id, text: notice, parse_mode: "HTML", reply_markup: kb });
    else await api(env.BOT_TOKEN, "sendMessage", { chat_id: env.ADMIN_GROUP_ID, text: notice, parse_mode: "HTML", reply_markup: kb });
  } catch {}
  await api(env.BOT_TOKEN, "sendMessage", { chat_id: u.user_id, text: "⏳ 您的第一条含链接消息已提交管理员审核，通过后会转发，请稍等。" }).catch(() => {});
  return true;
}

async function handleSpamHoldCallback(cb, env) {
  const { data, message: msg, from } = cb;
  const [act, holdId] = (data || "").split(":");
  const answer = (text, alert = false) => api(env.BOT_TOKEN, "answerCallbackQuery", { callback_query_id: cb.id, text, show_alert: alert }).catch(() => {});
  if (!(await isAuthAdmin(from.id, env))) return answer("无权", true);
  // v2 (F): ATOMIC claim. The old code read the hold, checked status==="held" in JS,
  // then UPDATE ... SET status=? with no status guard and no changes check — two
  // admins clicking at once both read "held" and both forwarded the message.
  // Now: a single UPDATE ... WHERE id=? AND status='held' RETURNING *; only the
  // caller whose statement returns a row won the claim. The loser gets no row and
  // is told the hold was already processed. Same pattern as the verify attempts.
  const claimed = await sql(env,
    "UPDATE spam_holds SET status = ? WHERE id = ? AND status = 'held' RETURNING *",
    [act === "release" ? "released" : "rejected", holdId], "first");
  if (!claimed) return answer("该审核已处理", true);
  const hold = claimed;
  if (act === "release") {
    const u = await getUser(hold.user_id, env);
    // v3.8 (review #2): releasing a held link trusts the user for later links.
    // (relayToTopic below sets it again on the successful forward; harmless.)
    await updUser(hold.user_id, { user_info: { link_ok: true } }, env, { cachedUserInfo: u.user_info });
    // Forward the ORIGINAL message (still in the user's chat) so media/caption survive.
    await relayToTopic({ message_id: Number(hold.message_id), text: hold.text, from: { id: Number(hold.user_id), first_name: u.user_info?.name || "User" }, chat: { id: Number(hold.user_id) }, date: Math.floor(Number(hold.created_at) / 1000) }, u, env, null);
    if (msg) api(env.BOT_TOKEN, "editMessageText", { chat_id: msg.chat.id, message_id: msg.message_id, text: `✅ 已放行 (${escapeHTML(hold.reason)})`, parse_mode: "HTML" }).catch(() => {});
    return answer("已放行");
  }
  const u = await getUser(hold.user_id, env);
  const c = (u.block_count || 0) + 1;
  const max = parseInt(await getCfg("block_threshold", env), 10) || 5;
  await updUser(hold.user_id, { block_count: c, is_blocked: c >= max }, env, { cachedUserInfo: u.user_info });
  if (c >= max) { const uu = await getUser(hold.user_id, env); await manageBlacklist(env, uu, { id: hold.user_id, first_name: u.user_info?.name || "User" }, true).catch(() => {}); }
  if (msg) api(env.BOT_TOKEN, "editMessageText", { chat_id: msg.chat.id, message_id: msg.message_id, text: `🚫 已拒绝并计 1 次 (${c}/${max})`, parse_mode: "HTML" }).catch(() => {});
  return answer("已拒绝");
}

function genNonce(len = 24) {
  const bytes = new Uint8Array(len);
  crypto.getRandomValues(bytes);
  let s = "";
  for (const b of bytes) s += (b % 36).toString(36);
  return s;
}

function sleep(ms) {
  return new Promise(r => setTimeout(r, ms));
}

const getUMeta = (tgUser, dbUser, d) => {
  const id = tgUser.id.toString();
  const name = (((tgUser.first_name || "") + " " + (tgUser.last_name || "")).trim() || tgUser.first_name || "User");
  const timeStr = new Date(d * 1000).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai", hour12: false });
  const note = dbUser.user_info?.note ? `\n📝 <b>备注:</b> ${escapeHTML(dbUser.user_info.note)}` : "";
  return {
    userId: id,
    name,
    topicName: `${name} | ${id}`.substring(0, 128),
    card: `<b>🪪 用户资料</b>\n👤: <code>${escapeHTML(name)}</code>\n🆔: <code>${escapeHTML(id)}</code>${note}\n🕒: <code>${escapeHTML(timeStr)}</code>`
  };
};

const getBtns = (id, blk) => ({
  inline_keyboard: [
    [{ text: "👤 主页", url: `tg://user?id=${id}` }],
    [{ text: blk ? "✅ 解封" : "🚫 屏蔽", callback_data: `${blk ? "unblock" : "block"}:${id}` }],
    [{ text: "✏️ 备注", callback_data: `note:set:${id}` }, { text: "📌 置顶", callback_data: `pin_card:${id}` }]
  ]
});

// --- 18. Commands ---
async function registerCommands(env) {
  try {
    await api(env.BOT_TOKEN, "deleteMyCommands", { scope: { type: "default" } });
    await api(env.BOT_TOKEN, "setMyCommands", { commands: [{ command: "start", description: "开始 / Start" }], scope: { type: "default" } });

    const admins = [...(env.ADMIN_IDS || "").split(/[,，]/), ...(await getJsonCfg("authorized_admins", env))];
    const uniqueAdmins = [...new Set(admins.map(i => i.toString().trim()).filter(Boolean))];

    for (const id of uniqueAdmins) {
      await api(env.BOT_TOKEN, "setMyCommands", {
        commands: [{ command: "start", description: "面板" }, { command: "help", description: "帮助" }, { command: "reset", description: "重置用户验证(主管理员)" }, { command: "recall", description: "撤回发给用户的所有消息" }],
        scope: { type: "chat", chat_id: id }
      });
    }
  } catch {}
}

// --- 19. 回调处理（黑名单/备注/置顶/未读已阅） ---
async function handleCallback(cb, env) {
  const { data, message: msg, from } = cb;
  const [act, p1, p2] = (data || "").split(":");

  // NEW: inline verification callbacks v:<verifyId>:<idx|trap>
  if (act === "v") return handleInlineVerifyCallback(cb, env);
  // NEW: first-link hold review release:<id> / reject:<id>
  if (act === "release" || act === "reject") return handleSpamHoldCallback(cb, env);

  if (act === "inbox" && p1 === "del") {
    // v2 (A): the old code called deleteMessage unconditionally and swallowed the
    // failure with .catch(()=>{}). Telegram only allows deleting a message sent
    // less than 48h ago, so an old card's "已阅" button silently did nothing every
    // time — and the stored inbox_msg_id was never cleared, so the next message
    // kept trying to edit a deleted card. Use the callback message's own Telegram
    // date (msg.date) as the age source; if it is too old, skip the delete and
    // clear the stored card id/date instead of retrying forever.
    const del = await safeDeleteMessage(env.BOT_TOKEN, msg.chat.id, msg.message_id, msg.date);
    // v3.1 (haiku): if the card could not be deleted — too old (>48h, never call
    // deleteMessage on it again) or already gone / not deletable — mark it read
    // in place instead of leaving it unchanged: edit the card to "✅ 已阅" with
    // an empty keyboard. The edit itself may fail (already gone, or "message is
    // not modified"); swallow that quietly — the record is cleared below either
    // way and the callback is still answered.
    if (!del.ok) {
      try {
        await api(env.BOT_TOKEN, "editMessageText", {
          chat_id: msg.chat.id,
          message_id: msg.message_id,
          text: "✅ 已阅",
          reply_markup: { inline_keyboard: [] }
        });
      } catch {}
    }
    if (p2) {
      // v2 (K): pass only the changed field as a patch — never spread the whole
      // stale user_info object over the fresh DB row (that was a lost-update).
      await updUser(p2, { user_info: { last_notify: 0, inbox_msg_id: null, inbox_msg_date: null } }, env);
    }
    return api(env.BOT_TOKEN, "answerCallbackQuery", { callback_query_id: cb.id, text: del.ok ? "已处理" : del.skipped === "too_old" ? "该卡片已超过 48 小时，无法删除，已标记为已阅" : "旧消息无法删除，已标记为已阅" }).catch(() => {});
  }

  if (act === "note" && p1 === "set") {
    await setCfg(`admin_state:${from.id}`, JSON.stringify({ action: "input_note", target: p2 }), env);
    return api(env.BOT_TOKEN, "sendMessage", {
      chat_id: msg.chat.id,
      message_thread_id: msg.message_thread_id,
      text: "⌨️ 请回复备注内容 (回复 /clear 清除):"
    });
  }

  if (act === "config") {
    if (!(await isPrimaryAdmin(from.id, env))) {
      return api(env.BOT_TOKEN, "answerCallbackQuery", { callback_query_id: cb.id, text: "无权", show_alert: true }).catch(() => {});
    }
    await api(env.BOT_TOKEN, "answerCallbackQuery", { callback_query_id: cb.id }).catch(() => {});
    const [, t, k, v] = (data || "").split(":");
    return handleAdminConfig(msg.chat.id, msg.message_id, t, k, v, env);
  }

  if (msg.chat.id.toString() === env.ADMIN_GROUP_ID && ["block", "unblock"].includes(act)) {
    if (!(await isAuthAdmin(from.id, env))) {
      return api(env.BOT_TOKEN, "answerCallbackQuery", { callback_query_id: cb.id, text: "无权", show_alert: true }).catch(() => {});
    }
    const isB = act === "block";
    const uid = p1;
    const u = await getUser(uid, env);
    await updUser(uid, { is_blocked: isB, block_count: 0 }, env);

    if (u.user_info.card_msg_id) {
      api(env.BOT_TOKEN, "editMessageReplyMarkup", {
        chat_id: env.ADMIN_GROUP_ID,
        message_id: u.user_info.card_msg_id,
        reply_markup: getBtns(uid, isB)
      }).catch(() => {});
    }
    await manageBlacklist(env, u, { id: uid, first_name: u.user_info.name || "User", username: u.user_info.username }, isB);
    api(env.BOT_TOKEN, "answerCallbackQuery", { callback_query_id: cb.id, text: isB ? "已屏蔽" : "已解封" }).catch(() => {});
  }

  if (act === "pin_card") {
    if (!(await isAuthAdmin(from.id, env))) {
      return api(env.BOT_TOKEN, "answerCallbackQuery", { callback_query_id: cb.id, text: "无权", show_alert: true }).catch(() => {});
    }
    api(env.BOT_TOKEN, "pinChatMessage", { chat_id: msg.chat.id, message_id: msg.message_id, message_thread_id: msg.message_thread_id }).catch(() => {});
    api(env.BOT_TOKEN, "answerCallbackQuery", { callback_query_id: cb.id, text: "已置顶" }).catch(() => {});
  }
}

// --- 20. 管理员回复（无文字回执） ---
async function handleAdminReply(msg, env) {
  if (!msg.message_thread_id || msg.from.is_bot || !(await isAuthAdmin(msg.from.id, env))) return;

  const stateStr = await getCfg(`admin_state:${msg.from.id}`, env);
  if (stateStr) {
    const state = safeParse(stateStr);
    if (state.action === "input_note") {
      const u = await getUser(state.target, env);
      // v2 (K): pass only the changed field. The old code passed the whole
      // (possibly stale) user_info object as the patch, overwriting newer fields.
      await updUser(state.target, { user_info: { note: msg.text === "/clear" || msg.text === "清除" ? "" : msg.text } }, env);
      await setCfg(`admin_state:${msg.from.id}`, "", env);

      if (u.topic_id && u.user_info.card_msg_id) {
        const meta = getUMeta(
          { id: state.target, first_name: u.user_info.name, username: u.user_info.username },
          u,
          u.user_info.join_date || Date.now() / 1000
        );
        api(env.BOT_TOKEN, "editMessageText", {
          chat_id: env.ADMIN_GROUP_ID,
          message_id: u.user_info.card_msg_id,
          text: meta.card,
          parse_mode: "HTML",
          reply_markup: getBtns(state.target, u.is_blocked)
        }).catch(() => {});
      }
      return api(env.BOT_TOKEN, "sendMessage", { chat_id: msg.chat.id, message_thread_id: msg.message_thread_id, text: "✅ 备注已更新" });
    }
  }

  const uid = (await sql(env, "SELECT user_id FROM users WHERE topic_id = ?", msg.message_thread_id.toString(), "first"))?.user_id;
  if (!uid) return;

  try {
    const sent = await api(env.BOT_TOKEN, "copyMessage", { chat_id: uid, from_chat_id: msg.chat.id, message_id: msg.message_id });
    // v3.71: record the bot message id sent to the user, so topic-close and /recall
    // can delete it again. Without this row the bulk recall has nothing to delete.
    if (sent?.message_id) {
      await sql(env, "INSERT INTO admin_msgs (user_id, message_id) VALUES (?, ?)", [uid, sent.message_id.toString()]);
    }
  } catch {
    api(env.BOT_TOKEN, "sendMessage", { chat_id: msg.chat.id, message_thread_id: msg.message_thread_id, text: "❌ 发送失败 (用户可能已停止Bot)" }).catch(() => {});
  }
}

// --- 21. 编辑消息提示 ---
// v2 (L): an edited message now goes through the SAME filter as a new message
// (keyword + type filter + first-link hold via runMessageFilters). Previously it
// bypassed all of them and was forwarded to the admin topic as a plain notice.
// Auto-reply and busy-reply are deliberately NOT re-triggered on an edit.
// v3.4: the v2/v3.3 version silently returned with NO admin notice at all when
// the editor was blocked / unverified, or when the filter said "filtered" or
// "held" — a user-reported repro (plain text "测试" -> "成功了吗", original
// shown in the topic, edit shown nowhere) proved a plain edit could vanish.
// handleEdit now ALWAYS sends exactly one notice to the admin topic whenever
// a topic exists, labelled by outcome; only a missing topic_id returns silently
// (there is nowhere to send the notice). Blocked / unverified editors still get
// a notice — the notice is admin-side audit info only, and the state is labelled
// in it. Edited content is NEVER forwarded to the other party as a message, and
// blocked / filtered content reaches the admin topic only inside a labelled
// notice, so the L security property (an edit cannot smuggle an ad past the
// filters unlabelled) is preserved.
async function handleEdit(msg, env) {
  const u = await getUserFresh(msg.from.id.toString(), env);
  if (!u.topic_id) return; // v3.4: the ONLY silent return — nowhere to send the notice
  // State label for the notice (admins are exempt: their own state is irrelevant).
  const isAdmin = await isAuthAdmin(u.user_id, env);
  const stateBits = [];
  if (!isAdmin) {
    if (u.is_blocked) stateBits.push("该用户已被屏蔽");
    if (u.user_state !== "verified") stateBits.push("该用户当前未验证");
  }
  const stateNote = stateBits.length ? `（${stateBits.join("，")}）` : "";
  const sendTopic = (text) =>
    api(env.BOT_TOKEN, "sendMessage", {
      chat_id: env.ADMIN_GROUP_ID,
      message_thread_id: u.topic_id,
      text,
      parse_mode: "HTML"
    }).catch(() => {});
  // v3.4: pass {isEdit:true} so the editor is NOT told "系统不接收 X" /
  // "含有违禁词" as if this were a new message — the admin notice covers it.
  // opts.reason carries the outcome detail for the label below.
  const filterReason = {};
  const filterResult = await runMessageFilters(msg, u, env, null, { isEdit: true, reason: filterReason });
  const txt = msg.text || msg.caption || "[非文本]";
  if (filterResult === "blocked") {
    await sendTopic(`✏️ <b>用户修改后的消息含违禁词，已拦截 (${u.block_count}/${parseInt(await getCfg("block_threshold", env), 10) || 5})：</b>\n${escapeHTML(txt.slice(0, 500))}`);
    return;
  }
  if (filterResult === "held") {
    // maybeHoldFirstLink already sent the admin topic a "首条外链待审核" notice
    // with release/reject buttons; sending a second edit notice would duplicate it.
    return;
  }
  if (filterResult === "filtered") {
    const typeName = filterReason.name || "该类型";
    await sendTopic(`✏️ <b>用户修改后的消息已被过滤（${escapeHTML(typeName)}），未转发原文:</b>${stateNote}\n${escapeHTML(txt.slice(0, 500))}`);
    return;
  }
  // "ok": same notice as the original v3.71, plus the messages-table sync.
  try {
    await sql(env, "INSERT OR REPLACE INTO messages (user_id, message_id, text, date) VALUES (?,?,?,?)", [u.user_id, msg.message_id, msg.text || "", msg.date || Math.floor(Date.now() / 1000)]);
  } catch {}
  await sendTopic(`✏️ <b>用户修改了消息:</b>${stateNote}\n${escapeHTML(txt)}`);
}

// --- 22. 面板（移除回执功能项） ---
async function handleAdminConfig(cid, mid, type, key, val, env) {
  const render = (txt, kb) =>
    api(env.BOT_TOKEN, mid ? "editMessageText" : "sendMessage", {
      chat_id: cid,
      message_id: mid,
      text: txt,
      parse_mode: "HTML",
      reply_markup: kb
    });
  const back = { text: "🔙 返回", callback_data: "config:menu" };

  try {
    if (!type || type === "menu") {
      if (!key)
        return render("⚙️ <b>控制面板</b>", {
          inline_keyboard: [
            [{ text: "📝 基础", callback_data: "config:menu:base" }, { text: "🤖 自动回复", callback_data: "config:menu:ar" }],
            [{ text: "🚫 屏蔽词", callback_data: "config:menu:kw" }, { text: "🛠 过滤", callback_data: "config:menu:fl" }],
            [{ text: "👮 协管", callback_data: "config:menu:auth" }, { text: "💾 备份/通知", callback_data: "config:menu:bak" }],
            [{ text: "🌙 营业状态", callback_data: "config:menu:busy" }]
          ]
        });

      if (key === "base") {
        const mode = await getCfg("captcha_mode", env);
        const captchaOn = await getBool("enable_verify", env);
        const qaOn = await getBool("enable_qa_verify", env);
        const imgOn = await getBool("enable_image_captcha", env); // v3.71: SVG image captcha
        const verifyMode = await getCfg("verify_mode", env);
        const casOn = await getBool("enable_cas", env); // v3.2: CAS switch, default off
        const holdOn = await getBool("enable_first_link_hold", env); // v3.2: first-link hold switch, default off
        let statusText = "❌ 已关闭";
        if (captchaOn) statusText = mode === "recaptcha" ? "Google" : "Cloudflare";

        return render(`基础配置\n验证码模式: ${statusText}\n图形验证码: ${imgOn ? "✅ 开启" : "❌ 关闭"}\n问题验证: ${qaOn ? "✅" : "❌"}\n验证方式: ${verifyMode}\nCAS 云黑名单: ${casOn ? "✅ 开启" : "❌ 关闭"}\n首条外链审核: ${holdOn ? "✅ 开启" : "❌ 关闭"}`, {
          inline_keyboard: [
            [{ text: "欢迎语", callback_data: "config:edit:welcome_msg" }, { text: "问题", callback_data: "config:edit:verif_q" }, { text: "答案", callback_data: "config:edit:verif_a" }],
            [{ text: `验证方式: ${verifyMode} ›`, callback_data: `config:menu:verify` }],
            [{ text: `验证码模式: ${statusText} ›`, callback_data: `config:menu:captcha` }],
            [{ text: `图形验证码: ${imgOn ? "✅ 开启" : "❌ 关闭"}`, callback_data: `config:toggle:enable_image_captcha:${!imgOn}` }],
            [{ text: `问题验证: ${qaOn ? "✅ 开启" : "❌ 关闭"}`, callback_data: `config:toggle:enable_qa_verify:${!qaOn}` }],
            [{ text: `🚫 CAS 云黑名单: ${casOn ? "✅ 开启" : "❌ 关闭"}`, callback_data: `config:toggle:enable_cas:${!casOn}` }],
            [{ text: `🔗 首条外链审核: ${holdOn ? "✅ 开启" : "❌ 关闭"}`, callback_data: `config:toggle:enable_first_link_hold:${!holdOn}` }],
            [back]
          ]
        });
      }

      // v3.3: verify-mode submenu — one button per mode, current one marked ✅.
      // Picking a mode (config:set_verify:<mode>) sets it directly and
      // re-renders THIS submenu, so no cycling and no trip back to the menu.
      if (key === "verify") {
        const curMode = (await getCfg("verify_mode", env) || "turnstile").toString();
        const modes = [
          ["turnstile", "🌐 网页验证（Turnstile / reCAPTCHA）"],
          ["emoji", "🎯 内联找不同（3x3）"],
          ["quiz", "❓ 内联常识题（2x2）"],
          ["emoji_then_turnstile", "🎯➡️🌐 内联失败 2 次后升级网页验证"],
          ["qa", "💬 问答验证"],
          ["off", "⛔ 关闭验证"],
        ];
        const lines = modes.map(([m, d]) => `${m === curMode ? "✅" : "▫️"} ${m} — ${d}`).join("\n");
        return render(`🛡️ <b>验证方式</b>\n当前: <b>${curMode}</b>\n\n${lines}`, {
          inline_keyboard: [
            ...modes.map(([m]) => [{ text: `${m === curMode ? "✅ " : ""}${m}`, callback_data: `config:set_verify:${m}` }]),
            [{ text: "🔙 返回基础", callback_data: "config:menu:base" }],
          ],
        });
      }

      // v3.3: captcha-mode submenu — one button per option, current one marked ✅.
      // Semantics identical to the old rotate_mode cycle: Cloudflare →
      // captcha_mode=turnstile + enable_verify=true; Google → captcha_mode=
      // recaptcha + enable_verify=true; 关闭 → enable_verify=false, captcha_mode
      // left as-is. Picking re-renders THIS submenu.
      if (key === "captcha") {
        const mode = await getCfg("captcha_mode", env);
        const on = await getBool("enable_verify", env);
        const cur = !on ? "off" : (mode === "recaptcha" ? "recaptcha" : "turnstile");
        const curLabel = cur === "off" ? "已关闭" : cur === "recaptcha" ? "Google reCAPTCHA" : "Cloudflare Turnstile";
        const opts = [
          ["turnstile", "☁️ Cloudflare Turnstile"],
          ["recaptcha", "🔍 Google reCAPTCHA"],
          ["off", "⛔ 关闭验证"],
        ];
        return render(`🔐 <b>验证码模式</b>\n当前: <b>${curLabel}</b>`, {
          inline_keyboard: [
            ...opts.map(([v, label]) => [{ text: `${v === cur ? "✅ " : ""}${label}`, callback_data: `config:set_captcha:${v}` }]),
            [{ text: "🔙 返回基础", callback_data: "config:menu:base" }],
          ],
        });
      }

      if (key === "fl") return render("🛠 <b>过滤设置</b> (点击切换)", await getFilterKB(env));
      if (["ar", "kw", "auth"].includes(key)) return render(`列表: ${key}`, await getListKB(key, env));

      if (key === "bak") {
        const bid = await getCfg("backup_group_id", env),
          uid = await getCfg("unread_topic_id", env),
          blk = await getCfg("blocked_topic_id", env);
        return render(`💾 <b>备份与通知</b>\n备份群: ${bid || "无"}\n未读话题: ${uid ? `✅ (${uid})` : "⏳"}\n黑名单话题: ${blk ? `✅ (${blk})` : "⏳"}`, {
          inline_keyboard: [
            [{ text: "设备份群", callback_data: "config:edit:backup_group_id" }, { text: "清备份", callback_data: "config:cl:backup_group_id" }],
            [{ text: "重置聚合话题", callback_data: "config:cl:unread_topic_id" }, { text: "重置黑名单", callback_data: "config:cl:blocked_topic_id" }],
            [back]
          ]
        });
      }

      if (key === "busy") {
        const on = await getBool("busy_mode", env),
          msgText = await getCfg("busy_msg", env);
        return render(`🌙 <b>营业状态</b>\n当前: ${on ? "🔴 休息中" : "🟢 营业中"}\n回复语: ${escapeHTML(msgText)}`, {
          inline_keyboard: [
            [{ text: `切换为 ${on ? "🟢 营业" : "🔴 休息"}`, callback_data: `config:toggle:busy_mode:${!on}` }],
            [{ text: "✏️ 修改回复语", callback_data: "config:edit:busy_msg" }],
            [back]
          ]
        });
      }
    }

    if (type === "toggle") {
      await setCfg(key, val, env);
      // v3.71: toggling the SVG image captcha or Q&A returns to the base page,
      // same linkage as upload (enable_qa_verify / enable_image_captcha / enable_verify).
      return key === "busy_mode"
        ? handleAdminConfig(cid, mid, "menu", "busy", null, env)
        : key === "enable_qa_verify" || key === "enable_image_captcha" || key === "enable_cas" || key === "enable_first_link_hold"
          ? handleAdminConfig(cid, mid, "menu", "base", null, env)
          : render("🛠 <b>过滤设置</b>", await getFilterKB(env));
    }

    if (type === "cl") {
      await setCfg(key, key === "authorized_admins" ? "[]" : "", env);
      return handleAdminConfig(
        cid,
        mid,
        "menu",
        key === "unread_topic_id" || key === "blocked_topic_id" ? "bak" : key === "authorized_admins" ? "auth" : "bak",
        null,
        env
      );
    }

    if (type === "del") {
      const realK = key === "kw" ? "block_keywords" : key === "auth" ? "authorized_admins" : "keyword_responses";
      const arr = await getJsonCfg(realK, env);
      const list = Array.isArray(arr) ? [...arr] : [];
      // v2 (J): new buttons carry an index (see getListKB). Remove by index.
      // Fallback: buttons already on screen from before v2 carry an id or the raw
      // value — match those instead, so old panels still work. Index deletion has a
      // known small race (the list changing between render and click deletes the
      // item now at that index); the panel is admin-only and single-user in
      // practice, and the fallback keeps old buttons functional.
      const idx = /^-?\d+$/.test(val || "") ? parseInt(val, 10) : -1;
      if (idx >= 0 && idx < list.length) list.splice(idx, 1);
      else { const kept = list.filter(i => (i.id || i).toString() !== val); list.length = 0; list.push(...kept); }
      await setCfg(realK, JSON.stringify(list), env);
      return render(`\u5217\u8868: ${key}`, await getListKB(key, env));
    }

    if (type === "edit" || type === "add") {
      await setCfg(`admin_state:${cid}`, JSON.stringify({ action: "input", key: key + (type === "add" ? "_add" : "") }), env);

      let promptText = `请输入 ${key} 的值 (/cancel 取消):`;
      if (key === "ar" && type === "add") promptText = `请输入自动回复规则，格式：\n<b>关键词===回复内容</b>\n\n例如：价格===请联系人工客服\n(/cancel 取消)`;
      if (key === "welcome_msg") promptText = `请发送新的欢迎语 (/cancel 取消):\n\n• 支持 <b>文字</b> 或 <b>图片/视频/GIF</b>\n• 支持占位符: {name}\n• 直接发送媒体即可`;
      return api(env.BOT_TOKEN, "editMessageText", { chat_id: cid, message_id: mid, text: promptText, parse_mode: "HTML" });
    }

    // v3.3: direct pick from the verify submenu — one click, no cycling —
    // then re-render the verify submenu itself with the new ✅.
    if (type === "set_verify") {
      const order = ["turnstile", "emoji", "quiz", "emoji_then_turnstile", "qa", "off"];
      const next = order.includes(key) ? key : "turnstile";
      await setCfg("verify_mode", next, env);
      return handleAdminConfig(cid, mid, "menu", "verify", null, env);
    }

    // v3.3: direct pick from the captcha submenu. Semantics identical to the
    // old rotate_mode cycle, one step at a time (see the submenu comment).
    if (type === "set_captcha") {
      if (key === "turnstile") {
        await setCfg("captcha_mode", "turnstile", env);
        await setCfg("enable_verify", "true", env);
      } else if (key === "recaptcha") {
        await setCfg("captcha_mode", "recaptcha", env);
        await setCfg("enable_verify", "true", env);
      } else if (key === "off") {
        await setCfg("enable_verify", "false", env);
      }
      return handleAdminConfig(cid, mid, "menu", "captcha", null, env);
    }

    if (type === "rotate_verify") {
      const order = ["turnstile", "emoji", "quiz", "emoji_then_turnstile", "qa", "off"];
      const cur = (await getCfg("verify_mode", env) || "turnstile").toString();
      const next = order[(order.indexOf(cur) + 1) % order.length] || "turnstile";
      await setCfg("verify_mode", next, env);
      // v3.3 (legacy button, kept for panels already on screen): same cycling
      // semantics, but re-render the base page instead of a bare confirmation
      // with only a 🔙 button to the main menu.
      return handleAdminConfig(cid, mid, "menu", "base", null, env);
    }

    if (type === "rotate_mode") {
      const currentMode = await getCfg("captcha_mode", env);
      const isEnabled = await getBool("enable_verify", env);
      let nextMode = "turnstile",
        nextEnable = "true",
        toast = "已切换: Cloudflare";
      if (isEnabled) {
        if (currentMode === "turnstile") {
          nextMode = "recaptcha";
          toast = "已切换: Google";
        } else {
          nextEnable = "false";
          nextMode = currentMode;
          toast = "验证已关闭";
        }
      }
      await setCfg("captcha_mode", nextMode, env);
      await setCfg("enable_verify", nextEnable, env);
      // v3.3 (legacy button, kept for panels already on screen): same cycling
      // semantics, but re-render the base page instead of a bare confirmation
      // with only a 🔙 button to the main menu.
      return handleAdminConfig(cid, mid, "menu", "base", null, env);
    }
  } catch (e) {
    console.error("handleAdminConfig error:", e);
  }
}

async function getFilterKB(env) {
  const s = async k => ((await getBool(k, env)) ? "✅" : "❌");
  const b = (t, k, v) => ({ text: `${t} ${v}`, callback_data: `config:toggle:${k}:${v === "❌"}` });

  const keys = [
    "enable_forward_forwarding",
    "enable_image_forwarding",
    "enable_audio_forwarding",
    "enable_sticker_forwarding",
    "enable_link_forwarding",
    "enable_channel_forwarding",
    "enable_text_forwarding"
  ];
  const vals = await Promise.all(keys.map(k => s(k)));

  return {
    inline_keyboard: [
      [b("转发", keys[0], vals[0])],
      [b("媒体", keys[1], vals[1]), b("语音", keys[2], vals[2])],
      [b("贴纸", keys[3], vals[3]), b("链接", keys[4], vals[4])],
      [b("频道", keys[5], vals[5]), b("文本", keys[6], vals[6])],
      [{ text: "🔙 返回", callback_data: "config:menu" }]
    ]
  };
}

async function getListKB(type, env) {
  const k = type === "ar" ? "keyword_responses" : type === "kw" ? "block_keywords" : "authorized_admins";
  const l = await getJsonCfg(k, env);
  // v2 (J): callback_data is now a short INDEX (config:del:<type>:<index>), never the
  // raw keyword / admin id. The old code embedded the raw value: a keyword containing
  // ":" was truncated by the ":" split in the del handler (delete silently failed),
  // and a keyword longer than 64 bytes (Telegram's callback_data limit) made the
  // whole panel send fail with BUTTON_DATA_INVALID. The value is resolved
  // server-side from the D1 list at click time. Button text is truncated for display.
  const btns = (Array.isArray(l) ? l : []).map((i, idx) => {
    const label = type === "ar" ? (i.keywords || "") : (i && typeof i === "object" ? (i.value ?? i.keywords ?? "") : String(i));
    const short = label.length > 30 ? label.slice(0, 30) + "\u2026" : label;
    const cd = cbData(`config:del:${type}:${idx}`);
    return cd ? [{ text: `\u{1F5D1} ${short}`, callback_data: cd }] : [];
  }).filter(r => r.length);
  btns.push([{ text: "\u2795 \u6dfb\u52a0", callback_data: `config:add:${type}` }], [{ text: "\u{1F519} \u8fd4\u56de", callback_data: "config:menu" }]);
  return { inline_keyboard: btns };
}

async function handleAdminInput(id, msg, state, env) {
  const txt = msg.text || "";
  if (txt === "/cancel") {
    await deleteCfg(`admin_state:${id}`, env); // v2 (I): was a raw DELETE, left CACHE stale
    return handleAdminConfig(id, null, "menu", null, null, env);
  }

  let k = state.key,
    val = txt;
  try {
    if (k === "welcome_msg") {
      if (msg.photo || msg.video || msg.animation) {
        let fileId, type;
        if (msg.photo) {
          type = "photo";
          fileId = msg.photo[msg.photo.length - 1].file_id;
        } else if (msg.video) {
          type = "video";
          fileId = msg.video.file_id;
        } else if (msg.animation) {
          type = "animation";
          fileId = msg.animation.file_id;
        }
        val = JSON.stringify({ type: type, file_id: fileId, caption: msg.caption || "" });
      } else {
        val = txt;
      }
    } else if (k.endsWith("_add")) {
      k = k.replace("_add", "");
      const realK = k === "ar" ? "keyword_responses" : k === "kw" ? "block_keywords" : "authorized_admins";
      const list = await getJsonCfg(realK, env);
      const arr = Array.isArray(list) ? list : [];
      if (k === "ar") {
        const [kk, rr] = txt.split("===");
        if (kk && rr) arr.push({ keywords: kk, response: rr, id: Date.now() });
        else return api(env.BOT_TOKEN, "sendMessage", { chat_id: id, text: "❌ 格式错误，请使用：关键词===回复内容" });
      } else arr.push(txt);
      val = JSON.stringify(arr);
      k = realK;
    } else if (k === "authorized_admins") {
      val = JSON.stringify(txt.split(/[,，]/).map(s => s.trim()).filter(Boolean));
    }

    await setCfg(k, val, env);
    await deleteCfg(`admin_state:${id}`, env); // v2 (I): was a raw DELETE, left CACHE stale
    const displayVal = val.startsWith("{") && k === "welcome_msg" ? "[媒体配置]" : val.substring(0, 100);
    // v3.3: the confirmation now carries a panel button (the panel itself is
    // still re-sent right below, as before — this button is a shortcut on the
    // confirmation message itself, no input-flow change).
    await api(env.BOT_TOKEN, "sendMessage", { chat_id: id, text: `✅ ${k} 已更新:\n${displayVal}`, reply_markup: { inline_keyboard: [[{ text: "⚙️ 打开控制面板", callback_data: "config:menu" }]] } }).catch(() => {});
    await handleAdminConfig(id, null, "menu", null, null, env);
  } catch (e) {
    api(env.BOT_TOKEN, "sendMessage", { chat_id: id, text: `❌ 失败: ${e.message}` }).catch(() => {});
  }
}

// --- v2: test-only exports (Cloudflare Workers ignores extra exports) ---
// Exposed so smoke-test.mjs can exercise the changed functions directly against a
// fake D1 + fake fetch, without driving the whole webhook. Not used at runtime.
export const __test__ = {
  api, markUpdateOnce, getCfg, setCfg, deleteCfg, getUser, getUserFresh, updUser,
  handleCallback, handleInlineVerifyCallback, handleSpamHoldCallback, handlePrivate,
  handleEdit, handleVerifiedMsg, runMessageFilters, maybeHoldFirstLink,
  safeDeleteMessage, safeRegexTest, keywordToRegExp, cachedRegexTest, normalizeText, keywordHit, cbData,
  isNotModifiedError, isTopicGoneError, checkCasBlacklist, getListKB,
  getAdminSets, checkRateLimit, sendStart, getBool, getJsonCfg,
  generateImageCaptcha, buildCaptchaSvg, handleTopicClose, handleVerifyPage, ensureDbInit,
  sendTurnstileChallenge, handleTokenSubmit, sendManualHold
};
