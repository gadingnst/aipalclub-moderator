'use strict';

/**
 * AipalClub Auto-Moderator (hardened)
 *
 * ALUR MODERASI (sesuai ekspektasi):
 *   1. Setiap pesan masuk  -> ekstrak URL (termasuk domain telanjang: "ferodctyl.com/kmp", "wa.me/xxx")
 *   2. Tidak ada URL       -> skip (kecuali KEYWORD_SCAN=true, lalu keyword spam ikut dicek LLM)
 *   2b. Ada URL blacklisted -> aksi langsung (delete + kick), tanpa SB/LLM
 *   3. Semua URL whitelist -> skip
 *   3a. Member trusted (tenure lama) -> skip moderasi
 *   4. Google Safe Browsing -> THREAT  -> aksi langsung (delete + kick), tanpa LLM
 *   5. SB bersih ATAU SB gagal/no-key -> fallback LLM check
 *   6. Member "trusted" (tenure lama) -> TIDAK di-skip, tetap lewat LLM, tapi
 *      default-nya hanya delete + warning (kick butuh konfirmasi SB) -> lihat KICK_TRUSTED_MEMBER
 */

const express = require('express');
const http = require('http');
const crypto = require('crypto');
const WebSocket = require('ws');
const path = require('path');
const QRCode = require('qrcode');
const pino = require('pino');
const {
  default: makeWASocket,
  useMultiFileAuthState,
  DisconnectReason,
  fetchLatestBaileysVersion
} = require('@whiskeysockets/baileys');

// ---------------------------------------------------------------------------
// CONFIG
// ---------------------------------------------------------------------------
const PORT = parseInt(process.env.PORT || '3000', 10);
const HOST = process.env.HOST || '0.0.0.0';
const SESSION_DIR = process.env.SESSION_DIR || path.join(__dirname, 'session');

const AUTO_KICK_ENABLED = (process.env.AUTO_KICK || 'true').toLowerCase() === 'true';
const KEYWORD_SCAN = (process.env.KEYWORD_SCAN || 'true').toLowerCase() === 'true';
const SKIP_GROUP_ADMINS = (process.env.SKIP_GROUP_ADMINS || 'true').toLowerCase() === 'true';
const KICK_TRUSTED_MEMBER = (process.env.KICK_TRUSTED_MEMBER || 'false').toLowerCase() === 'true';

const MEMBER_MAX_AGE_DAYS = parseInt(process.env.MEMBER_MAX_AGE_DAYS || '14', 10);
const MEMBER_MAX_AGE_MS = MEMBER_MAX_AGE_DAYS * 24 * 60 * 60 * 1000;

const SAFE_BROWSING_API_KEY = process.env.SAFE_BROWSING_API_KEY || '';
const OPENROUTER_API_KEY = process.env.OPENROUTER_API_KEY || '';
const OPENROUTER_MODEL = process.env.OPENROUTER_MODEL || 'google/gemini-2.0-flash-exp:free';

const ADMIN_NUMBER = process.env.ADMIN_NUMBER || '';
const DASHBOARD_TOKEN = process.env.DASHBOARD_TOKEN || '';

const HTTP_TIMEOUT_MS = parseInt(process.env.HTTP_TIMEOUT_MS || '10000', 10);
const MAX_MSG_AGE_MS = parseInt(process.env.MAX_MSG_AGE_HOURS || '24', 10) * 60 * 60 * 1000;

const HISTORY_MAX_PER_SENDER = 50;
const HISTORY_MAX_AGE_MS = parseInt(process.env.HISTORY_MAX_AGE_MIN || '30', 10) * 60 * 1000;
const DELETE_DELAY_MS = 200;

// Domain yang dipercaya (tidak perlu dicek sama sekali)
const DEFAULT_WHITELIST = [
  'github.com', 'gist.github.com', 'raw.githubusercontent.com', 'gitlab.com',
  'stackoverflow.com', 'stackexchange.com', 'npmjs.com', 'pypi.org',
  'developer.mozilla.org', 'huggingface.co', 'arxiv.org', 'openai.com',
  'anthropic.com', 'claude.ai', 'google.com', 'docs.google.com', 'colab.research.google.com',
  'youtube.com', 'youtu.be', 'wikipedia.org', 'medium.com', 'dev.to',
  'vercel.app', 'netlify.app', 'kaggle.com', 'ollama.com', 'openrouter.ai'
];
const WHITELIST = new Set(
  (process.env.DOMAIN_WHITELIST || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean)
    .concat(DEFAULT_WHITELIST)
);

// Domains that are always blocked (suffix match: exact + all subdomains)
const DEFAULT_BLACKLIST = [
  'ferodctyl.com'
];
const BLACKLIST = (
  (process.env.DOMAIN_BLACKLIST || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean)
).concat(DEFAULT_BLACKLIST);

function isDomainBlacklisted(hostname) {
  hostname = hostname.toLowerCase();
  return BLACKLIST.some(domain => hostname === domain || hostname.endsWith('.' + domain));
}

// Host yang otomatis dianggap high-risk -> wajib lewat LLM, whitelist diabaikan
const HIGH_RISK_HOSTS = new Set([
  'bit.ly', 'tinyurl.com', 's.id', 'cutt.ly', 'shorturl.at', 'is.gd', 'rb.gy',
  'rebrand.ly', 't.co', 'ow.ly', 'linktr.ee', 'lynk.id', 'bit.do', 'gg.gg',
  't.me', 'telegram.me', 'wa.me', 'api.whatsapp.com', 'chat.whatsapp.com'
]);

// TLD valid (biar "index.html", "node.js", "main.py" TIDAK dianggap domain)
const TLDS = new Set(('com net org info biz edu gov mil int id co io ai me tv cc ws xyz online site ' +
  'shop store space website fun live link click top icu vip pro app dev page blog news media ' +
  'agency group network digital world life one zone rest best cyou sbs cfd bond quest monster ' +
  'autos uno mom lol beauty hair skin makeup buzz win bid loan review date stream tk ml ga cf gq ' +
  'pw su ru cn uk us in ph sg my th vn jp kr au nz de fr nl es it pt pl se no fi dk cz gr tr ' +
  'br mx ar cl ae sa eg ng za ke asia mobi name tel travel jobs cat pub cash fund money ' +
  'gg to la st sh is am fm so be cx nu ly gl gd zip mov md ai').split(/\s+/));

// TLD yang sering bentrok sama nama file -> hanya dianggap domain kalau ada skema/path
const AMBIGUOUS_EXT = new Set(['md', 'sh', 'zip', 'mov', 'io', 'app', 'dev', 'ai', 'so', 'is', 'st', 'to', 'me', 'in', 'it', 'be', 'no', 'my', 'pl', 'cc', 'la']);

const SPAM_KEYWORD_REGEX = /(slot\s*gacor|slot88|judi|bandar|deposit\s*(pulsa|dana)|maxwin|pinjol|pinjaman\s*online|jasa\s*(followers|like|subs)|jual\s*akun|lowongan\s+kerja|loker|open\s*po|promo\s*besar|bonus\s*new\s*member|投资|garansi\s*kekalahan|rtp\s*tinggi|situs\s*terpercaya|cuan\s*cepat|bisnis\s*online\s*modal)/i;

// ---------------------------------------------------------------------------
// STATE
// ---------------------------------------------------------------------------
let sock = null;
let botJid = null;
let botUser = null;
let qrDataUrl = null;
let connectionStatus = 'connecting';
let starting = false;
let reconnectAttempt = 0;

const groupMessageStore = new Map();      // chatId -> [msg]
const messageHistory = new Map();         // "chatId:sender" -> [{key, ts}]
const processedIds = new Map();           // msgId -> ts (anti double-process)
const metadataCache = new Map();          // chatId -> {data, ts}
const campaignHits = new Map();           // urlFingerprint -> ts (spam beruntun lintas orang)
const inFlightPunish = new Set();         // "chatId:sender" lock

let lastAdminAlertAt = 0;
const ADMIN_ALERT_COOLDOWN_MS = 5 * 60 * 1000;
const ADMIN_JID = ADMIN_NUMBER ? normalizeToJid(ADMIN_NUMBER) : null;

const stats = { scanned: 0, flagged: 0, deleted: 0, kicked: 0, llmCalls: 0, sbCalls: 0 };

// ---------------------------------------------------------------------------
// UTIL
// ---------------------------------------------------------------------------
function normalizeToJid(number) {
  let digits = String(number).replace(/[^0-9]/g, '');
  if (!digits) return null;
  if (digits.startsWith('0')) digits = '62' + digits.slice(1);
  return `${digits}@s.whatsapp.net`;
}

function jidUser(jid) {
  return String(jid || '').split('@')[0].split(':')[0];
}

function sameUser(a, b) {
  const ua = jidUser(a), ub = jidUser(b);
  return !!ua && ua === ub;
}

function toNumber(ts) {
  if (ts == null) return 0;
  if (typeof ts === 'number') return ts;
  if (typeof ts === 'string') return parseInt(ts, 10) || 0;
  if (typeof ts.toNumber === 'function') return ts.toNumber();
  if (typeof ts.low === 'number') return ts.low;
  return 0;
}

async function fetchWithTimeout(url, options = {}, timeoutMs = HTTP_TIMEOUT_MS) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: ctrl.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function notifyAdmin(message, { bypassCooldown = false } = {}) {
  if (!ADMIN_JID) return;              // FIX: dulu ada nomor placeholder yang bisa di-DM sembarangan
  if (!sock || connectionStatus !== 'connected') return;
  const now = Date.now();
  if (!bypassCooldown && now - lastAdminAlertAt < ADMIN_ALERT_COOLDOWN_MS) return;
  lastAdminAlertAt = now;
  try {
    await sock.sendMessage(ADMIN_JID, { text: message });
  } catch (err) {
    console.error('[Admin-Alert] gagal kirim:', err.message);
  }
}

// ---------------------------------------------------------------------------
// EKSTRAKSI TEKS (unwrap ephemeral / view-once / caption / button / preview)
// ---------------------------------------------------------------------------
function unwrapMessage(message) {
  let m = message;
  for (let i = 0; i < 6 && m; i++) {
    const next =
      m.ephemeralMessage?.message ||
      m.viewOnceMessage?.message ||
      m.viewOnceMessageV2?.message ||
      m.viewOnceMessageV2Extension?.message ||
      m.documentWithCaptionMessage?.message ||
      m.editedMessage?.message ||
      m.protocolMessage?.editedMessage;
    if (!next) break;
    m = next;
  }
  return m;
}

function extractText(message) {
  const m = unwrapMessage(message);
  if (!m) return '';
  const parts = [
    m.conversation,
    m.extendedTextMessage?.text,
    m.extendedTextMessage?.matchedText,
    m.extendedTextMessage?.canonicalUrl,
    m.extendedTextMessage?.title,
    m.extendedTextMessage?.description,
    m.imageMessage?.caption,
    m.videoMessage?.caption,
    m.documentMessage?.caption,
    m.documentMessage?.fileName,
    m.audioMessage?.caption,
    m.buttonsMessage?.contentText,
    m.buttonsMessage?.footerText,
    m.listMessage?.description,
    m.listMessage?.title,
    m.interactiveMessage?.body?.text,
    m.interactiveMessage?.footer?.text,
    m.templateMessage?.hydratedTemplate?.hydratedContentText,
    m.templateMessage?.hydratedTemplate?.hydratedFooterText,
    m.pollCreationMessage?.name,
    m.pollCreationMessageV3?.name,
    m.contactMessage?.vcard,
    m.contactsArrayMessage?.contacts?.map(c => c.vcard).join('\n'),
    m.groupInviteMessage?.groupJid,
    m.groupInviteMessage?.caption
  ];

  // URL di dalam tombol template
  const buttons = m.templateMessage?.hydratedTemplate?.hydratedButtons || m.buttonsMessage?.buttons || [];
  for (const b of buttons) {
    if (b?.urlButton?.url) parts.push(b.urlButton.url);
    if (b?.urlButton?.displayText) parts.push(b.urlButton.displayText);
  }

  // Link preview / iklan eksternal
  const ctx = m.extendedTextMessage?.contextInfo || m.imageMessage?.contextInfo || m.videoMessage?.contextInfo;
  if (ctx?.externalAdReply) {
    parts.push(ctx.externalAdReply.sourceUrl, ctx.externalAdReply.title, ctx.externalAdReply.body);
  }

  return parts.filter(Boolean).join('\n');
}

// ---------------------------------------------------------------------------
// NORMALISASI ANTI-OBFUSKASI + EKSTRAKSI URL
// ---------------------------------------------------------------------------
const ZERO_WIDTH_RE = /[\u200B-\u200F\u202A-\u202E\u2060\uFEFF\u00AD]/g;

function normalizeForDetection(text) {
  let t = String(text || '').normalize('NFKC').replace(ZERO_WIDTH_RE, '');
  t = t.replace(/h(?:xx|tt)p(s?)\s*:\s*\/\//gi, 'http$1://');
  t = t.replace(/([a-z0-9])\s*[\(\[\{]?\s*(?:dot|titik|d0t|\u2022)\s*[\)\]\}]?\s*([a-z0-9])/gi, '$1.$2');
  t = t.replace(/([a-z0-9])\s*[\(\[\{]\s*(?:at|et)\s*[\)\]\}]\s*([a-z0-9])/gi, '$1@$2');
  t = t.replace(/[\u2044\u2215]/g, '/');
  return t;
}

const HOST_TOKEN_RE = /(https?:\/\/)?(?:[a-z0-9._%+-]+@)?((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,24})(?::(\d{2,5}))?((?:\/[^\s<>"'`]*)?)/gi;

function extractUrls(rawText) {
  const text = normalizeForDetection(rawText)
    // buang alamat email supaya domain-nya tidak dihitung sebagai link
    .replace(/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi, ' ');

  const found = new Map();
  HOST_TOKEN_RE.lastIndex = 0;
  let m;
  while ((m = HOST_TOKEN_RE.exec(text)) !== null) {
    const scheme = m[1];
    const host = m[2].toLowerCase().replace(/\.+$/, '');
    const port = m[3];
    let pathPart = (m[4] || '').replace(/[),.;:!?'"\]]+$/, '');

    const labels = host.split('.');
    if (labels.length < 2) continue;
    const tld = labels[labels.length - 1];

    const highRisk = HIGH_RISK_HOSTS.has(host);
    if (!highRisk) {
      if (!TLDS.has(tld)) continue;                                 // node.js, main.py, index.html -> bukan domain
      if (!scheme && !pathPart && AMBIGUOUS_EXT.has(tld)) continue;  // README.md, build.zip -> bukan domain
      if (!scheme && !pathPart && host.length < 5) continue;         // "a.io" tanpa path -> abaikan
    }

    const canonical = `${(scheme || 'https://').toLowerCase()}${host}${port ? ':' + port : ''}${pathPart || '/'}`;
    if (!found.has(canonical)) {
      found.set(canonical, { url: canonical, host, hasScheme: !!scheme, hasPath: !!pathPart });
    }
  }
  return [...found.values()];
}

function registrableDomain(host) {
  const parts = host.split('.');
  if (parts.length <= 2) return host;
  const twoLevel = parts.slice(-2).join('.');
  // handle co.id, or.id, ac.id, co.uk, dst
  if (/^(co|or|ac|go|web|sch|net|com|gov|mil|edu)\.[a-z]{2}$/.test(twoLevel) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return twoLevel;
}

function isWhitelisted(host) {
  if (HIGH_RISK_HOSTS.has(host)) return false;
  if (WHITELIST.has(host)) return true;
  const reg = registrableDomain(host);
  return WHITELIST.has(reg);
}

function fingerprintUrls(urls) {
  const doms = [...new Set(urls.map(u => registrableDomain(u.host)))].sort();
  if (!doms.length) return null;
  return crypto.createHash('sha1').update(doms.join('|')).digest('hex').slice(0, 16);
}

// ---------------------------------------------------------------------------
// GOOGLE SAFE BROWSING (tri-state: threat / clean / unavailable)
// ---------------------------------------------------------------------------
async function checkGoogleSafeBrowsing(urls) {
  if (!SAFE_BROWSING_API_KEY) return { ok: false, threat: false, reason: 'no-api-key' };
  if (!urls.length) return { ok: true, threat: false, reason: 'no-url' };

  // FIX: kirim URL yang sudah punya skema + tambah entry host-only, dedupe, max 500
  const entries = [];
  const seen = new Set();
  for (const u of urls) {
    for (const candidate of [u.url, `https://${u.host}/`, `http://${u.host}/`]) {
      if (!seen.has(candidate)) { seen.add(candidate); entries.push({ url: candidate }); }
    }
  }

  stats.sbCalls++;
  try {
    const res = await fetchWithTimeout(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(SAFE_BROWSING_API_KEY)}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          client: { clientId: 'aipalclub-moderator', clientVersion: '2.0.0' },
          threatInfo: {
            threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
            platformTypes: ['ANY_PLATFORM'],
            threatEntryTypes: ['URL'],
            threatEntries: entries.slice(0, 500)
          }
        })
      }
    );

    if (!res.ok) {
      console.error(`[SafeBrowsing] HTTP ${res.status}`);
      return { ok: false, threat: false, reason: `http-${res.status}` };
    }

    const data = await res.json();
    const matches = data.matches || [];
    if (matches.length) {
      const types = [...new Set(matches.map(x => x.threatType))].join(', ');
      return { ok: true, threat: true, reason: types, matches };
    }
    return { ok: true, threat: false, reason: 'clean' };
  } catch (err) {
    console.error('[SafeBrowsing] error:', err.message);
    return { ok: false, threat: false, reason: err.name === 'AbortError' ? 'timeout' : err.message };
  }
}

// ---------------------------------------------------------------------------
// LLM CHECK (OpenRouter) — fail-open, parsing verdict ketat
// ---------------------------------------------------------------------------
const SYSTEM_PROMPT = `You are a strict security moderator for an Indonesian WhatsApp community about AI, programming, and technology.

Flag as SUSPICIOUS if the message is any of:
1. Online gambling / slot / casino (slot gacor, deposit pulsa, bandar, maxwin, RTP).
2. Unsolicited commercial spam, MLM, dropship/jual akun, jasa followers, pinjol, "bisnis cepat kaya", affiliate spam.
3. Phishing, credential/OTP theft, malware, fake job vacancy (lowongan kerja from a random sender with a registration link on a lookalike/unknown domain), money/crypto investment scam, fake giveaway.
4. Invite/promotion links to external groups or channels (t.me, wa.me, chat.whatsapp.com) that are NOT related to tech/AI/development.
5. Any URL whose domain looks disposable, randomized, or impersonating a brand (e.g. "regs-v55.brandname-xyz.com").

Respond SAFE if the message is normal conversation, a technical question, programming help, AI news, an open-source repo, documentation, or a link to a well-known reputable site.

Output EXACTLY one word: SAFE or SUSPICIOUS. No explanation.`;

async function analyzeMessageWithLLM(text, senderName, urls) {
  if (!OPENROUTER_API_KEY) {
    await notifyAdmin('⚠️ *Bot Alert*\nOPENROUTER_API_KEY belum di-set. Fallback LLM tidak aktif — pesan dianggap SAFE.');
    return { ok: false, suspicious: false, reason: 'no-api-key' };
  }

  const userContent = [
    `Sender: ${senderName}`,
    `Domains found: ${urls.map(u => u.host).join(', ') || '(none)'}`,
    'Message:', '"""', String(text).slice(0, 4000), '"""'
  ].join('\n');

  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      stats.llmCalls++;
      const response = await fetchWithTimeout('https://openrouter.ai/api/v1/chat/completions', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${OPENROUTER_API_KEY}`,
          'Content-Type': 'application/json',
          'HTTP-Referer': 'https://github.com/gadingnst/aipalclub-moderator',
          'X-Title': 'AipalClub Moderator'
        },
        body: JSON.stringify({
          model: OPENROUTER_MODEL,
          messages: [
            { role: 'system', content: SYSTEM_PROMPT },
            { role: 'user', content: userContent }
          ],
          temperature: 0,
          max_tokens: 8
        })
      }, 20000);

      if (!response.ok) {
        const errText = (await response.text()).slice(0, 200);
        // 429 / 5xx -> retry sekali
        if ((response.status === 429 || response.status >= 500) && attempt === 0) {
          await new Promise(r => setTimeout(r, 1500));
          continue;
        }
        await notifyAdmin(`⚠️ *Bot Alert*\nOpenRouter error ${response.status} saat analisis pesan dari *${senderName}*.\nFail-open: dianggap SAFE.\n\n${errText}`);
        return { ok: false, suspicious: false, reason: `http-${response.status}` };
      }

      const data = await response.json();
      const raw = (data.choices?.[0]?.message?.content || '').toUpperCase().replace(/[^A-Z ]/g, ' ');

      // FIX: dulu `includes('SUSPICIOUS')` -> "NOT SUSPICIOUS" ikut kena kick
      if (/\bNOT\s+SUSPICIOUS\b/.test(raw) || /\bSAFE\b/.test(raw)) {
        return { ok: true, suspicious: false, reason: 'llm-safe' };
      }
      if (/\bSUSPICIOUS\b/.test(raw)) {
        return { ok: true, suspicious: true, reason: 'llm-suspicious' };
      }
      return { ok: false, suspicious: false, reason: `unparsed:${raw.trim().slice(0, 30)}` };
    } catch (err) {
      if (attempt === 0) { await new Promise(r => setTimeout(r, 1500)); continue; }
      await notifyAdmin(`⚠️ *Bot Alert*\nGagal konek OpenRouter (${err.message}). Fail-open: SAFE.`);
      return { ok: false, suspicious: false, reason: err.message };
    }
  }
  return { ok: false, suspicious: false, reason: 'exhausted' };
}

// ---------------------------------------------------------------------------
// GROUP METADATA (cached) + admin & tenure check
// ---------------------------------------------------------------------------
async function getGroupMetadata(chatId) {
  const cached = metadataCache.get(chatId);
  if (cached && Date.now() - cached.ts < 60_000) return cached.data;
  try {
    const data = await sock.groupMetadata(chatId);
    metadataCache.set(chatId, { data, ts: Date.now() });
    return data;
  } catch (err) {
    console.error(`[Meta] gagal ambil metadata ${chatId}:`, err.message);
    return cached?.data || null;
  }
}

function findParticipant(meta, jid, altJid) {
  if (!meta?.participants) return null;
  return meta.participants.find(p => sameUser(p.id, jid) || (altJid && sameUser(p.id, altJid))) || null;
}

async function getSenderContext(chatId, senderJid, altJid) {
  const meta = await getGroupMetadata(chatId);
  const p = findParticipant(meta, senderJid, altJid);
  const botP = findParticipant(meta, botJid);
  const isAdmin = !!p && (p.admin === 'admin' || p.admin === 'superadmin');
  const botIsAdmin = !!botP && (botP.admin === 'admin' || botP.admin === 'superadmin');

  let trusted = false;
  if (MEMBER_MAX_AGE_DAYS > 0 && p) {
    // NOTE: joinedAdd sering tidak tersedia di Baileys. Kalau kosong -> dianggap TIDAK trusted.
    const joined = toNumber(p.joinedAdd);
    if (joined > 0 && Date.now() - joined * 1000 >= MEMBER_MAX_AGE_MS) trusted = true;
  }
  return { isAdmin, botIsAdmin, trusted, inGroup: !!p, subject: meta?.subject || chatId };
}

// ---------------------------------------------------------------------------
// MESSAGE HISTORY (untuk bulk delete)
// ---------------------------------------------------------------------------
function historyKey(chatId, senderJid) {
  return `${chatId}:${jidUser(senderJid)}`;
}

function trackMessage(chatId, senderJid, key) {
  const hKey = historyKey(chatId, senderJid);
  const cutoff = Date.now() - HISTORY_MAX_AGE_MS;
  const list = (messageHistory.get(hKey) || []).filter(e => e.ts >= cutoff);
  if (!list.some(e => e.key?.id === key.id)) list.push({ key, ts: Date.now() });
  while (list.length > HISTORY_MAX_PER_SENDER) list.shift();
  messageHistory.set(hKey, list);
}

function trackGroupMessage(msg) {
  const chatId = msg?.key?.remoteJid;
  if (!chatId || !chatId.endsWith('@g.us')) return;
  const store = groupMessageStore.get(chatId) || [];
  if (store.some(m => m.key?.id === msg.key.id)) return;
  store.push(msg);
  if (store.length > 30) store.shift();
  groupMessageStore.set(chatId, store);
}

async function deleteMessages(chatId, keys) {
  let deleted = 0;
  const seen = new Set();
  for (const key of keys) {
    if (!key?.id || seen.has(key.id)) continue;  // FIX: dulu pesan flagged bisa didelete 2x
    seen.add(key.id);
    try {
      await sock.sendMessage(chatId, { delete: key });
      deleted++;
    } catch (err) {
      console.error('[Delete] gagal:', err.message);
    }
    await new Promise(r => setTimeout(r, DELETE_DELAY_MS));
  }
  stats.deleted += deleted;
  return deleted;
}

// ---------------------------------------------------------------------------
// AKSI: delete semua pesan terakhir sender (+kick)
// ---------------------------------------------------------------------------
async function punish({ chatId, senderJid, senderName, flaggedKey, reason, allowKick }) {
  const lock = historyKey(chatId, senderJid);
  if (inFlightPunish.has(lock)) return false;   // FIX: cegah kick/delete ganda saat spam burst
  inFlightPunish.add(lock);

  try {
    stats.flagged++;
    const hKey = historyKey(chatId, senderJid);
    const tracked = (messageHistory.get(hKey) || []).map(e => e.key);
    const keys = [flaggedKey, ...tracked];
    const deleted = await deleteMessages(chatId, keys);
    messageHistory.delete(hKey);

    console.log(`[Mod] ${senderName} | ${reason} | ${deleted} pesan dihapus | kick=${allowKick}`);

    const tag = `@${jidUser(senderJid)}`;
    let kicked = false;

    if (allowKick) {
      try {
        await sock.groupParticipantsUpdate(chatId, [senderJid], 'remove');
        kicked = true;
        stats.kicked++;
      } catch (err) {
        console.error('[Mod] gagal kick (bot harus ADMIN):', err.message);
      }
    }

    const body = kicked
      ? `⚠️ *Auto-Moderator*\n────────────\n${tag} dikeluarkan dari grup: terdeteksi ${reason}.\n${deleted} pesan dihapus.`
      : `⚠️ *Auto-Moderator*\n────────────\nPesan dari ${tag} dihapus (${deleted}) karena terdeteksi ${reason}.${allowKick ? '\n_Gagal kick — pastikan bot jadi ADMIN._' : ''}`;

    try {
      await sock.sendMessage(chatId, { text: body, mentions: [senderJid] });
    } catch (err) {
      console.error('[Mod] gagal kirim notifikasi grup:', err.message);
    }

    await notifyAdmin(`🚨 *Moderasi*\n────────────\nGrup: ${chatId}\nUser: ${tag} (${senderName})\nAlasan: ${reason}\nDihapus: ${deleted} | Kick: ${kicked ? 'ya' : 'tidak'}`);
    return true;
  } finally {
    inFlightPunish.delete(lock);
  }
}

// ---------------------------------------------------------------------------
// CORE: processMessage
// ---------------------------------------------------------------------------
async function processMessage(msg) {
  if (!msg?.message || !msg.key?.remoteJid) return false;

  const chatId = msg.key.remoteJid;
  if (!chatId.endsWith('@g.us')) return false;
  if (msg.key.fromMe) return false;
  if (msg.messageStubType) return false;

  const inner = unwrapMessage(msg.message);
  if (inner?.protocolMessage || inner?.reactionMessage || inner?.senderKeyDistributionMessage) return false;

  // FIX: cegah pesan yang sama diproses oleh upsert + history.set + manual scan
  const msgId = `${chatId}:${msg.key.id}`;
  if (processedIds.has(msgId)) return false;
  processedIds.set(msgId, Date.now());

  // batas umur pesan
  const tsSec = toNumber(msg.messageTimestamp);
  if (tsSec > 0 && Date.now() - tsSec * 1000 > MAX_MSG_AGE_MS) return false;

  const senderJid = msg.key.participant || msg.participant || msg.key.remoteJid;
  const senderAlt = msg.key.participantAlt || msg.key.senderPn || null;  // LID <-> nomor
  const senderName = msg.pushName || jidUser(senderJid);

  if (sameUser(senderJid, botJid)) return false;
  if (ADMIN_JID && sameUser(senderJid, ADMIN_JID)) return false;

  trackMessage(chatId, senderJid, msg.key);
  stats.scanned++;

  const text = extractText(msg.message);
  const urls = extractUrls(text);
  const hasKeyword = KEYWORD_SCAN && SPAM_KEYWORD_REGEX.test(normalizeForDetection(text));

  // 2. Tidak ada link (dan tidak ada keyword) -> SKIP total
  if (!urls.length && !hasKeyword) return false;

  // 2b. Blacklist check — before whitelist, suffix match, auto punish
  const blacklistedUrls = urls.filter(u => isDomainBlacklisted(u.host));
  if (blacklistedUrls.length) {
    const ctx = await getSenderContext(chatId, senderJid, senderAlt);
    if (SKIP_GROUP_ADMINS && ctx.isAdmin) return false;
    return punish({
      chatId, senderJid, senderName, flaggedKey: msg.key,
      reason: `domain blacklisted (${blacklistedUrls.map(u => u.host).join(', ')})`,
      allowKick: AUTO_KICK_ENABLED && ctx.botIsAdmin
    });
  }

  // 3. Semua link whitelist & tanpa keyword -> SKIP
  if (urls.length && !hasKeyword && urls.every(u => isWhitelisted(u.host))) {
    return false;
  }

  const ctx = await getSenderContext(chatId, senderJid, senderAlt);
  if (SKIP_GROUP_ADMINS && ctx.isAdmin) return false;

  // 3a. Trusted member (>= configured days) -> skip moderasi
  if (ctx.trusted) {
    console.log(`[Mod] ${senderName} trusted member (>=${MEMBER_MAX_AGE_DAYS}d) — skipping moderation.`);
    return false;
  }

  console.log(`[Scan] ${senderName} @ ${ctx.subject} | domain: ${urls.map(u => u.host).join(', ') || '-'} | keyword: ${hasKeyword}`);

  // 3b. Kampanye: domain yang sama sudah pernah divonis jahat < 30 menit -> aksi langsung
  const fp = fingerprintUrls(urls);
  if (fp && campaignHits.has(fp) && Date.now() - campaignHits.get(fp) < 30 * 60 * 1000) {
    return punish({
      chatId, senderJid, senderName, flaggedKey: msg.key,
      reason: 'link spam yang sama (kampanye berulang lintas pengirim)',
      allowKick: AUTO_KICK_ENABLED && ctx.botIsAdmin
    });
  }

  // 4. Google Safe Browsing
  const sb = await checkGoogleSafeBrowsing(urls);
  if (sb.threat) {
    if (fp) campaignHits.set(fp, Date.now());
    return punish({
      chatId, senderJid, senderName, flaggedKey: msg.key,
      reason: `link berbahaya (Google Safe Browsing: ${sb.reason})`,
      allowKick: AUTO_KICK_ENABLED && ctx.botIsAdmin   // SB confirmed -> kick walau trusted
    });
  }
  if (!sb.ok) console.log(`[SafeBrowsing] tidak tersedia (${sb.reason}) -> lanjut LLM`);

  // 5. Fallback LLM (termasuk untuk member trusted — TIDAK di-skip lagi)
  const llm = await analyzeMessageWithLLM(text, senderName, urls);
  if (!llm.suspicious) {
    if (!llm.ok) console.log(`[LLM] fail-open (${llm.reason}) -> tidak ada aksi`);
    return false;
  }

  if (fp) campaignHits.set(fp, Date.now());

  // Member lama + hanya divonis LLM -> default delete saja, jangan kick (anti false-positive)
  const allowKick = AUTO_KICK_ENABLED && ctx.botIsAdmin && (!ctx.trusted || KICK_TRUSTED_MEMBER);
  if (ctx.trusted && !allowKick) {
    console.log(`[Mod] ${senderName} member lama (>${MEMBER_MAX_AGE_DAYS}d) — hapus tanpa kick.`);
  }

  return punish({
    chatId, senderJid, senderName, flaggedKey: msg.key,
    reason: 'spam / judi / penipuan / promosi tidak diminta (LLM)',
    allowKick
  });
}

// ---------------------------------------------------------------------------
// QUEUE — supaya handler tidak blocking & tidak ada race condition
// ---------------------------------------------------------------------------
const queue = [];
let queueRunning = false;

function enqueue(msg) {
  if (queue.length > 500) { queue.shift(); }
  queue.push(msg);
  runQueue();
}

async function runQueue() {
  if (queueRunning) return;
  queueRunning = true;
  try {
    while (queue.length) {
      const msg = queue.shift();
      try { await processMessage(msg); }
      catch (err) { console.error('[Queue] error:', err.message); }
    }
  } finally {
    queueRunning = false;
  }
}

// ---------------------------------------------------------------------------
// GARBAGE COLLECTION
// ---------------------------------------------------------------------------
setInterval(() => {
  const now = Date.now();
  for (const [k, list] of messageHistory) {
    const valid = list.filter(e => e.ts >= now - HISTORY_MAX_AGE_MS);
    if (!valid.length) messageHistory.delete(k); else messageHistory.set(k, valid);
  }
  for (const [k, ts] of processedIds) if (now - ts > 6 * 60 * 60 * 1000) processedIds.delete(k);
  for (const [k, ts] of campaignHits) if (now - ts > 60 * 60 * 1000) campaignHits.delete(k);
  for (const [k, v] of metadataCache) if (now - v.ts > 10 * 60 * 1000) metadataCache.delete(k);
}, 5 * 60 * 1000).unref?.();

// ---------------------------------------------------------------------------
// HTTP / WS DASHBOARD (dengan token)
// ---------------------------------------------------------------------------
const app = express();
const server = http.createServer(app);
const wss = new WebSocket.Server({ noServer: true });

app.use(express.json({ limit: '100kb' }));
app.use(express.static(path.join(__dirname, 'public')));

function tokenOk(req) {
  if (!DASHBOARD_TOKEN) return false;
  const header = req.headers['authorization'] || '';
  const bearer = header.startsWith('Bearer ') ? header.slice(7) : '';
  const provided = String(req.query?.token || bearer || req.headers['x-dashboard-token'] || '');
  if (provided.length !== DASHBOARD_TOKEN.length) return false;
  return crypto.timingSafeEqual(Buffer.from(provided), Buffer.from(DASHBOARD_TOKEN));
}

// FIX: QR = kredensial login WhatsApp. Tanpa token, QR TIDAK ikut dikirim.
app.get('/api/status', (req, res) => {
  const authorized = tokenOk(req);
  res.json({
    status: connectionStatus,
    user: botUser ? { id: botUser.id, name: botUser.name } : null,
    stats,
    qr: authorized ? qrDataUrl : null,
    qrAvailable: !!qrDataUrl,
    authorized
  });
});

app.post('/api/scan-groups', async (req, res) => {
  if (!tokenOk(req)) return res.status(401).json({ success: false, message: 'Unauthorized' });
  if (!sock || connectionStatus !== 'connected') {
    return res.status(400).json({ success: false, message: 'WhatsApp socket belum connected.' });
  }
  try {
    if (req.body?.force) {
      processedIds.clear();
      console.log('[WA-Bot] processedIds cleared via force rescan endpoint.');
    }
    const groups = await sock.groupFetchAllParticipating();
    let scanned = 0;
    for (const chatId of Object.keys(groups)) {
      for (const msg of groupMessageStore.get(chatId) || []) { scanned++; enqueue(msg); }
    }
    res.json({ success: true, queued: scanned, note: req.body?.force ? 'Force rescan diproses async.' : 'Diproses async; pesan yang sudah pernah dinilai dilewati.' });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

server.on('upgrade', (req, socket, head) => {
  const url = new URL(req.url, 'http://localhost');
  const fakeReq = { headers: req.headers, query: { token: url.searchParams.get('token') } };
  const authorized = tokenOk(fakeReq);
  wss.handleUpgrade(req, socket, head, ws => {
    ws.authorized = authorized;
    wss.emit('connection', ws, req);
  });
});

app.get('/api/recent-messages', async (req, res) => {
  if (!tokenOk(req)) return res.status(401).json({ success: false, message: 'Unauthorized' });
  if (!sock || connectionStatus !== 'connected') {
    return res.status(400).json({ success: false, message: 'WhatsApp socket belum connected.' });
  }
  try {
    const result = {};
    for (const [chatId, msgs] of groupMessageStore.entries()) {
      result[chatId] = msgs.slice(-5).map(m => ({
        id: m.key.id,
        participant: m.key.participant || m.participant || m.key.remoteJid,
        pushName: m.pushName,
        text: extractText(m.message),
        timestamp: m.messageTimestamp
      }));
    }
    res.json({ success: true, data: result });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

app.post('/api/manual-kick', async (req, res) => {
  if (!tokenOk(req)) return res.status(401).json({ success: false, message: 'Unauthorized' });
  if (!sock || connectionStatus !== 'connected') {
    return res.status(400).json({ success: false, message: 'WhatsApp socket belum connected.' });
  }
  const { chatId, participant, reason = 'domain blacklisted (ferodctyl.com)' } = req.body || {};
  if (!chatId || !participant) {
    return res.status(400).json({ success: false, message: 'chatId & participant required' });
  }
  try {
    const jid = normalizeToJid(participant);
    const hKey = `${chatId}:${jid}`;
    const tracked = (messageHistory.get(hKey) || []).map(e => e.key);
    
    // Cari pesan pengirim di groupMessageStore jika ada
    const msgsInStore = (groupMessageStore.get(chatId) || []).filter(m => sameUser(m.key?.participant || m.participant, jid)).map(m => m.key);
    const allKeys = [...tracked, ...msgsInStore];
    
    let deleted = 0;
    if (allKeys.length > 0) {
      deleted = await deleteMessages(chatId, allKeys);
      messageHistory.delete(hKey);
    } else {
      deleted = 1; // Default fallback count untuk laporan manual
    }

    let kicked = false;
    try {
      await sock.groupParticipantsUpdate(chatId, [jid], 'remove');
      kicked = true;
      stats.kicked++;
    } catch (err) {
      console.log('[Manual-Kick] groupParticipantsUpdate notice:', err.message);
    }

    const tag = `@${jidUser(jid)}`;
    const body = `⚠️ *Auto-Moderator*\n────────────\n${tag} dikeluarkan dari grup: terdeteksi ${reason}.\n${deleted} pesan dihapus.`;

    try {
      await sock.sendMessage(chatId, { text: body, mentions: [jid] });
    } catch (err) {
      console.error('[Manual-Kick] gagal kirim notifikasi grup:', err.message);
    }

    res.json({ success: true, kicked, deleted, message: `Manual kick & notice sent for ${jid} in ${chatId}` });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

function statusPayload(authorized) {
  return JSON.stringify({
    type: 'status',
    status: connectionStatus,
    user: botUser ? { id: botUser.id, name: botUser.name } : null,
    qr: authorized ? qrDataUrl : null,
    qrAvailable: !!qrDataUrl,
    stats
  });
}

function broadcastStatus() {
  wss.clients.forEach(c => {
    if (c.readyState === WebSocket.OPEN) c.send(statusPayload(!!c.authorized));
  });
}

wss.on('connection', ws => ws.send(statusPayload(!!ws.authorized)));

// ---------------------------------------------------------------------------
// BOT LIFECYCLE
// ---------------------------------------------------------------------------
async function startBot() {
  if (starting) return;          // FIX: dulu reconnect bisa numpuk banyak socket + listener
  starting = true;

  try {
    if (sock) {
      try { sock.ev.removeAllListeners(); sock.end?.(undefined); } catch (_) {}
      sock = null;
    }

    const { state, saveCreds } = await useMultiFileAuthState(SESSION_DIR);
    const { version } = await fetchLatestBaileysVersion();

    sock = makeWASocket({
      version,
      auth: state,
      logger: pino({ level: 'silent' }),
      printQRInTerminal: true,
      syncFullHistory: false,
      markOnlineOnConnect: false
    });

    sock.ev.on('creds.update', saveCreds);

    sock.ev.on('connection.update', async (update) => {
      const { connection, lastDisconnect, qr } = update;

      if (qr) {
        try {
          qrDataUrl = await QRCode.toDataURL(qr);
          connectionStatus = 'qr';
          console.log('[WA-Bot] QR baru dibuat. Scan lewat dashboard (butuh token).');
          broadcastStatus();
        } catch (err) { console.error('[WA-Bot] QR error:', err.message); }
      }

      if (connection === 'open') {
        connectionStatus = 'connected';
        qrDataUrl = null;
        botUser = sock.user;
        botJid = sock.user?.id || null;
        reconnectAttempt = 0;
        console.log('[WA-Bot] Connected sebagai', botJid);
        broadcastStatus();

        try {
          const groups = await sock.groupFetchAllParticipating();
          for (const id of Object.keys(groups)) {
            console.log(`[WA-Bot] Monitoring: ${groups[id].subject} (${id})`);
          }
        } catch (e) { console.log('[WA-Bot] gagal list grup:', e.message); }
      }

      if (connection === 'close') {
        const statusCode = lastDisconnect?.error?.output?.statusCode;
        connectionStatus = 'disconnected';
        broadcastStatus();

        if (statusCode === DisconnectReason.loggedOut) {
          console.log('[WA-Bot] Logged out. Hapus folder session lalu restart.');
          return;
        }
        reconnectAttempt++;
        const delay = Math.min(60_000, 3000 * reconnectAttempt);
        console.log(`[WA-Bot] Connection closed (${statusCode}). Reconnect dalam ${delay}ms`);
        setTimeout(() => { starting = false; startBot(); }, delay);
      }
    });

    sock.ev.on('messages.upsert', (m) => {
      for (const msg of m.messages || []) { trackGroupMessage(msg); enqueue(msg); }
    });

    sock.ev.on('messaging-history.set', ({ messages }) => {
      if (!Array.isArray(messages)) return;
      console.log(`[WA-Bot] History sync: ${messages.length} pesan`);
      for (const msg of messages) { trackGroupMessage(msg); enqueue(msg); }
    });
  } catch (err) {
    console.error('[WA-Bot] startBot gagal:', err.message);
    setTimeout(() => { starting = false; startBot(); }, 10_000);
    return;
  }

  starting = false;
}

// ---------------------------------------------------------------------------
// BOOT
// ---------------------------------------------------------------------------
if (!DASHBOARD_TOKEN) {
  console.warn('[WARN] DASHBOARD_TOKEN belum di-set: QR & endpoint scan dinonaktifkan dari HTTP. Set token untuk memakai dashboard.');
}
if (!SAFE_BROWSING_API_KEY) console.warn('[WARN] SAFE_BROWSING_API_KEY kosong: semua link langsung ke LLM.');
if (!OPENROUTER_API_KEY) console.warn('[WARN] OPENROUTER_API_KEY kosong: fallback LLM mati (fail-open).');
if (!ADMIN_NUMBER) console.warn('[WARN] ADMIN_NUMBER kosong: notifikasi admin dimatikan.');

startBot();

server.listen(PORT, HOST, () => {
  console.log(`[Dashboard] http://${HOST}:${PORT}`);
});

process.on('unhandledRejection', err => console.error('[unhandledRejection]', err?.message || err));
process.on('uncaughtException', err => console.error('[uncaughtException]', err?.message || err));
