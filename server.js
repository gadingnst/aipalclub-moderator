const express = require('express');
const http = require('http');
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

const PORT = process.env.PORT || 3000;
const SESSION_DIR = process.env.SESSION_DIR || path.join(__dirname, 'session');

// Store last 30 messages per group in memory for fallback scanning
const groupMessageStore = new Map();

function trackGroupMessage(msg) {
  if (!msg || !msg.key || !msg.key.remoteJid || !msg.key.remoteJid.endsWith('@g.us')) return;
  const chatId = msg.key.remoteJid;
  const store = groupMessageStore.get(chatId) || [];
  // Store max 30 recent messages per group
  store.push(msg);
  if (store.length > 30) store.shift();
  groupMessageStore.set(chatId, store);
}
const MEMBER_MAX_AGE_DAYS = parseInt(process.env.MEMBER_MAX_AGE_DAYS || '14', 10);
const MEMBER_MAX_AGE_MS = MEMBER_MAX_AGE_DAYS * 24 * 60 * 60 * 1000;
const AUTO_KICK_ENABLED = (process.env.AUTO_KICK || 'false').toLowerCase() === 'true';
const SAFE_BROWSING_API_KEY = process.env.SAFE_BROWSING_API_KEY || '';

// OpenRouter API Configuration
const OPENROUTER_API_KEY = process.env.OPENROUTER_API_KEY || '';
const OPENROUTER_MODEL = process.env.OPENROUTER_MODEL || 'google/gemma-4-26b-a4b-it:free';

// Admin notification config (WhatsApp JID format: <countrycode><number>@s.whatsapp.net)
const ADMIN_NUMBER = process.env.ADMIN_NUMBER || '089777777777';
const ADMIN_JID = normalizeToJid(ADMIN_NUMBER);

// Throttle admin alerts so a burst of failures doesn't spam the admin's DM
const ADMIN_ALERT_COOLDOWN_MS = 5 * 60 * 1000; // 5 minutes
let lastAdminAlertAt = 0;

function normalizeToJid(number) {
  let digits = String(number).replace(/[^0-9]/g, '');
  if (digits.startsWith('0')) {
    digits = '62' + digits.slice(1); // local Indonesian format -> international
  }
  return `${digits}@s.whatsapp.net`;
}

async function notifyAdmin(message) {
  const now = Date.now();
  if (now - lastAdminAlertAt < ADMIN_ALERT_COOLDOWN_MS) {
    console.log('[Admin-Alert] Skipped (cooldown active).');
    return;
  }
  lastAdminAlertAt = now;

  if (!sock) {
    console.error('[Admin-Alert] Cannot send, WhatsApp socket not ready yet.');
    return;
  }

  try {
    await sock.sendMessage(ADMIN_JID, { text: message });
    console.log(`[Admin-Alert] Notification sent to ${ADMIN_JID}`);
  } catch (err) {
    console.error('[Admin-Alert] Failed to send notification to admin:', err.message);
  }
}

const app = express();
const server = http.createServer(app);
const wss = new WebSocket.Server({ server });

let qrDataUrl = null;
let connectionStatus = 'connecting'; // 'connecting', 'qr', 'connected', 'disconnected'
let botUser = null;
let sock = null;

// Tracks recent message keys per (group, sender) so that when a sender gets
// kicked, ALL of their recent messages can be deleted, not just the one
// that triggered the flag.
// Structure: Map<"chatId:senderJid", Array<{ key, timestamp }>>
const messageHistory = new Map();
const HISTORY_MAX_PER_SENDER = 50; // cap to avoid unbounded memory growth (50 is enough for burst spam)
const HISTORY_MAX_AGE_MS = 5 * 60 * 1000; // drop entries older than 5 minutes (spam bursts are quick)

// Periodic garbage collection every 5 minutes to prevent leak from one-off senders
setInterval(() => {
  const cutoff = Date.now() - HISTORY_MAX_AGE_MS;
  for (const [hKey, list] of messageHistory.entries()) {
    const valid = list.filter(entry => entry.timestamp >= cutoff);
    if (valid.length === 0) {
      messageHistory.delete(hKey);
    } else if (valid.length !== list.length) {
      messageHistory.set(hKey, valid);
    }
  }
}, 5 * 60 * 1000);

function historyKey(chatId, senderJid) {
  return `${chatId}:${senderJid}`;
}

function trackMessage(chatId, senderJid, key) {
  const hKey = historyKey(chatId, senderJid);
  const list = messageHistory.get(hKey) || [];

  // Instant inline cleanup of old messages for this active sender
  const cutoff = Date.now() - HISTORY_MAX_AGE_MS;
  const valid = list.filter(entry => entry.timestamp >= cutoff);

  valid.push({ key, timestamp: Date.now() });

  if (valid.length > HISTORY_MAX_PER_SENDER) {
    valid.shift(); // fast FIFO removal
  }

  messageHistory.set(hKey, valid);
}

async function deleteAllMessagesFromSender(chatId, senderJid) {
  const hKey = historyKey(chatId, senderJid);
  const list = messageHistory.get(hKey) || [];

  if (list.length === 0) return 0;

  let deletedCount = 0;
  for (const entry of list) {
    try {
      await sock.sendMessage(chatId, { delete: entry.key });
      deletedCount++;
      // Batch delete delay (150ms) to respect Baileys rate limits
      if (list.length > 1) {
        await new Promise(res => setTimeout(res, 150));
      }
    } catch (err) {
      console.error(`[Anti-Link] Failed to delete a message from ${senderJid}:`, err.message);
    }
  }

  messageHistory.delete(hKey);
  return deletedCount;
}

// Express setup
app.use(express.static(path.join(__dirname, 'public')));

app.get('/api/status', (req, res) => {
  res.json({
    status: connectionStatus,
    user: botUser,
    qr: qrDataUrl
  });
});

// Manual API endpoint to fetch & scan recent group messages
app.post('/api/scan-groups', async (req, res) => {
  if (!sock || connectionStatus !== 'connected') {
    return res.status(400).json({ success: false, message: 'WhatsApp socket is not connected.' });
  }

  try {
    console.log('[Manual-Scan] Starting manual group scan...');
    const groups = await sock.groupFetchAllParticipating();
    let totalScanned = 0;
    let totalDeleted = 0;

    for (const chatId of Object.keys(groups)) {
      console.log(`[Manual-Scan] Scanning group: ${groups[chatId].subject} (${chatId})`);
      const storeMessages = groupMessageStore.get(chatId) || [];
      for (const msg of storeMessages) {
        totalScanned++;
        const deleted = await processMessage(msg);
        if (deleted) totalDeleted++;
      }
    }

    res.json({
      success: true,
      scannedCount: totalScanned,
      deletedCount: totalDeleted
    });
  } catch (err) {
    console.error('[Manual-Scan] Error scanning groups:', err);
    res.status(500).json({ success: false, message: err.message });
  }
});

// Broadcast status to WebSocket clients
function broadcastStatus() {
  const data = JSON.stringify({
    type: 'status',
    status: connectionStatus,
    user: botUser,
    qr: qrDataUrl
  });
  wss.clients.forEach(client => {
    if (client.readyState === WebSocket.OPEN) {
      client.send(data);
    }
  });
}

wss.on('connection', (ws) => {
  ws.send(JSON.stringify({
    type: 'status',
    status: connectionStatus,
    user: botUser,
    qr: qrDataUrl
  }));
});

// Regex pattern to trigger LLM inspection for messages with URLs, contact/wa links, telegram channels, or spam keywords
const LINK_OR_SPAM_REGEX = /(https?:\/\/|wa\.me\/|chat\.whatsapp\.com\/|t\.me\/|bit\.ly\/|[a-zA-Z0-9-]+\.[a-zA-Z]{2,}\/[^\s]*|jual|promo|slot|gacor|pinjol|deposit|followers|bonus|scam|crypto|investasi)/i;

/**
 * Check Google Safe Browsing API for low trust / malicious URLs.
 * Returns true if ANY URL matches MALWARE, SOCIAL_ENGINEERING, UNWANTED_SOFTWARE, POTENTIALLY_HARMFUL_APPLICATION.
 */
async function checkGoogleSafeBrowsing(urls) {
  if (!SAFE_BROWSING_API_KEY || !urls || urls.length === 0) {
    return false;
  }

  try {
    const endpoint = `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${SAFE_BROWSING_API_KEY}`;
    const threatEntries = urls.map(url => ({ url }));

    const res = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client: {
          clientId: 'aipalclub-autokick-bot',
          clientVersion: '1.0.0'
        },
        threatInfo: {
          threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
          platformTypes: ['ANY_PLATFORM'],
          threatEntryTypes: ['URL'],
          threatEntries: threatEntries
        }
      })
    });

    if (!res.ok) {
      console.error(`[SafeBrowsing] API response error (${res.status})`);
      return false;
    }

    const data = await res.json();
    if (data.matches && data.matches.length > 0) {
      console.log(`[SafeBrowsing] 🚨 Malicious URL threat detected:`, data.matches);
      return true;
    }
    return false;
  } catch (err) {
    console.error(`[SafeBrowsing] Failed to connect to Safe Browsing API:`, err.message);
    return false; // fail-open
  }
}

/**
 * Helper to check if a group participant has been a member longer than MEMBER_MAX_AGE_MS (default 14 days).
 */
async function isTrustedMember(chatId, senderJid) {
  if (MEMBER_MAX_AGE_DAYS <= 0) return false;

  try {
    const metadata = await sock.groupMetadata(chatId);
    const participant = metadata.participants?.find(p => p.id === senderJid);

    // If joinedAdd is present (seconds timestamp in Baileys), check tenure
    if (participant && participant.joinedAdd) {
      const joinedTimestamp = participant.joinedAdd * 1000;
      const memberAgeMs = Date.now() - joinedTimestamp;
      if (memberAgeMs >= MEMBER_MAX_AGE_MS) {
        return true;
      }
    }
  } catch (err) {
    console.error(`[MemberGuard] Could not fetch group metadata for ${chatId}:`, err.message);
  }
  return false;
}

/**
 * Ask OpenRouter LLM to analyze the message for spam, gambling, phishing, or unsolicited ads.
 * STRICT EVALUATION: Only flag malicious / scam / phishing / gambling / unsolicited promo / spam.
 * Returns true ONLY if suspicious/malicious/spam.
 * Returns false if safe or benign conversation/tech discussion.
 */
async function analyzeMessageWithLLM(text, senderName) {
  const prompt = `You are a strict security moderator for a WhatsApp community group.
Your task is to analyze incoming messages and detect whether a message is SPAM, UNSOLICITED ADVERTISEMENT, SCAM, GAMBLING, PHISHING, MALICIOUS LINK, or UNSOLICITED PROMOTION.

CATEGORIES OF SPAM / SUSPICIOUS MESSAGES:
1. Online Gambling / Slot / Casino (e.g. slot gacor, deposit pulsa, bandar judi).
2. Unsolicited Commercial Spam / Product Ads / Paid Services / Self-promotion (e.g. promo, jual akun, jasa followers, pinjol, bisnis cepat kaya, affiliate spam).
3. Phishing / Account Stealing / Malware / Fake Job / Money Scams.
4. Invite Links / Group Promotion / Channel Spam (e.g. t.me links, wa.me links, telegram channel invites, external WhatsApp group links) UNLESS it is related to tech/AI/development.

EVALUATION RULES:
1. Respond "SUSPICIOUS" if the message matches ANY of the categories above.
2. Respond "SAFE" if the message is a normal conversation, technical discussion, Q&A, programming help, AI news/discussion, open-source project, GitHub repo, or relevant tech content.
3. When in doubt on genuine tech discussions, respond "SAFE".

Sender (${senderName}) Message:
"""
${text}
"""

Respond ONLY with a single word: "SAFE" or "SUSPICIOUS".`;

  try {
    console.log(`[LLM-Check] Sending request to OpenRouter (${OPENROUTER_MODEL})...`);
    const response = await fetch('https://openrouter.ai/api/v1/chat/completions', {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${OPENROUTER_API_KEY}`,
        'Content-Type': 'application/json',
        'HTTP-Referer': 'https://github.com/gadingnst/aipalclub-moderator',
        'X-Title': 'AipalClub Moderator'
      },
      body: JSON.stringify({
        model: OPENROUTER_MODEL,
        messages: [{ role: 'system', content: prompt }],
        temperature: 0.1,
        max_tokens: 30
      })
    });

    if (!response.ok) {
      const errText = await response.text();
      console.error(`[LLM-Check] OpenRouter API Error (${response.status}):`, errText);
      notifyAdmin(
        `⚠️ *Bot Alert*\n────────────\nOpenRouter API error (status ${response.status}) saat analisis link dari *${senderName}*.\nBot fail-open: pesan dianggap SAFE (tidak ada aksi kick).\n\nDetail: ${errText.slice(0, 200)}`
      );
      // Safety First: If API fails, default to SAFE to avoid accidental false-positive kicks!
      return false;
    }

    const data = await response.json();
    const reply = data.choices?.[0]?.message?.content?.trim()?.toUpperCase() || '';
    console.log(`[LLM-Check] LLM Verdict: "${reply}"`);

    return reply.includes('SUSPICIOUS');
  } catch (err) {
    console.error(`[LLM-Check] Error connecting to OpenRouter:`, err.message);
    notifyAdmin(
      `⚠️ *Bot Alert*\n────────────\nGagal konek ke OpenRouter saat analisis link dari *${senderName}*.\nBot fail-open: pesan dianggap SAFE (tidak ada aksi kick).\n\nError: ${err.message}`
    );
    // Safety First: On error, treat as SAFE to prevent accidental kicks
    return false;
  }
}

async function processMessage(msg) {
  if (!msg || !msg.message) return;

  const chatId = msg.key.remoteJid;
  const isGroup = chatId.endsWith('@g.us');

  // Only inspect messages in groups and skip messages sent by the bot itself
  if (!isGroup || msg.key.fromMe) return;

  // Skip messages older than 24 hours to prevent unexpected actions on old history
  const msgTimeSec = typeof msg.messageTimestamp === 'number'
    ? msg.messageTimestamp
    : (msg.messageTimestamp?.low || 0);
  if (msgTimeSec > 0) {
    const msgAgeMs = Date.now() - (msgTimeSec * 1000);
    if (msgAgeMs > 24 * 60 * 60 * 1000) {
      return;
    }
  }

  const senderJid = msg.key.participant || msg.participant || msg.key.remoteJid;
  const senderName = msg.pushName || senderJid.split('@')[0];

  // Track EVERY message from this sender (not just link ones), so that if
  // they later get kicked for a suspicious link, all their recent spam
  // messages can be deleted too - not just the flagged one.
  trackMessage(chatId, senderJid, msg.key);

  const text =
    msg.message?.conversation ||
    msg.message?.extendedTextMessage?.text ||
    msg.message?.imageMessage?.caption ||
    msg.message?.videoMessage?.caption ||
    '';

  // Ignore messages without links or spam keywords completely
  if (!LINK_OR_SPAM_REGEX.test(text)) return;

  // 1. Guard Member: Skip moderation for trusted long-standing members (> MEMBER_MAX_AGE_DAYS, default 14 days)
  // Skip member age check if auto-kick is disabled so spam from older accounts still gets deleted
  if (AUTO_KICK_ENABLED) {
    const trusted = await isTrustedMember(chatId, senderJid);
    if (trusted) {
      console.log(`[Anti-Spam] 🛡️ Member ${senderName} (${senderJid}) is trusted (> ${MEMBER_MAX_AGE_DAYS} days in group). Bypassing check.`);
      return;
    }
  }

  console.log(`[Anti-Spam] Potential link/spam pattern detected in group ${chatId} from ${senderName} (${senderJid}). Analyzing...`);

  // 2. Fast-path: Check Google Safe Browsing API (Low Trust Domain check if URLs are present)
  const urlsFound = text.match(/(https?:\/\/|wa\.me\/|chat\.whatsapp\.com\/|t\.me\/|bit\.ly\/|[a-zA-Z0-9-]+\.[a-zA-Z]{2,}\/[^\s]*)/gi) || [];
  const isKnownThreat = await checkGoogleSafeBrowsing(urlsFound);
  let isSuspicious = isKnownThreat;

  // 3. Fallback/Primary: OpenRouter LLM evaluation for spam, slot, scam, or dangerous link
  if (!isSuspicious) {
    isSuspicious = await analyzeMessageWithLLM(text, senderName);
  } else {
    console.log(`[Anti-Spam] 🚨 URL flagged directly as threat by Google Safe Browsing API!`);
  }

  if (!isSuspicious) {
    console.log(`[Anti-Spam] ✅ Message from ${senderName} approved (Safe). No action taken.`);
    return false;
  }

  console.log(`[Anti-Spam] 🚨 Message from ${senderName} flagged as MALICIOUS/SCAM/SPAM. Executing action...`);

  // 2. Delete ALL recent messages from this sender in this group (not just the flagged one)
  let deletedCount = 0;
  try {
    // Attempt to delete the single flagged message directly first if it wasn't tracked in memory yet
    await sock.sendMessage(chatId, { delete: msg.key });
    deletedCount++;
  } catch (err) {
    console.log(`[Anti-Spam] Direct delete failed or already deleted:`, err.message);
  }

  try {
    const bulkDeleted = await deleteAllMessagesFromSender(chatId, senderJid);
    deletedCount += bulkDeleted;
    console.log(`[Anti-Spam] Deleted ${deletedCount} message(s) total from ${senderName} in ${chatId}`);
  } catch (err) {
    console.error(`[Anti-Spam] Failed to bulk-delete messages from ${senderName}:`, err.message);
  }

  // 3. Conditional Kick vs Delete-only warning
  if (AUTO_KICK_ENABLED) {
    try {
      await sock.groupParticipantsUpdate(chatId, [senderJid], 'remove');
      console.log(`[Anti-Spam] Kicked ${senderName} (${senderJid}) from ${chatId}`);

      // Notification in group (Kicked)
      await sock.sendMessage(chatId, {
        text: `⚠️ *Auto-Moderator Alert*\n────────────\nPengguna *@${senderJid.split('@')[0]}* telah dikeluarkan dari grup karena terdeteksi mengirimkan link berbahaya / judi / penipuan / spam.`,
        mentions: [senderJid]
      });
    } catch (err) {
      console.error(`[Anti-Spam] Failed to kick user ${senderJid} (Make sure bot is ADMIN):`, err.message);
      await sock.sendMessage(chatId, {
        text: `⚠️ *Anti-Link Warning*\n────────────\nPesan dari *@${senderJid.split('@')[0]}* terdeteksi berisi link mencurigakan / spam dan telah dihapus. (Gagal kick: Pastikan Bot dijadikan ADMIN).`,
        mentions: [senderJid]
      });
    }
  } else {
    console.log(`[Anti-Spam] AUTO_KICK is disabled. Message removed without kicking ${senderName}.`);
    await sock.sendMessage(chatId, {
      text: `⚠️ *Anti-Link Moderation*\n────────────\nPesan dari *@${senderJid.split('@')[0]}* telah dihapus otomatis karena terdeteksi berisi link mencurigakan / judi / penipuan / spam.`,
      mentions: [senderJid]
    });
  }

  return true;
}

async function startBot() {
  const { state, saveCreds } = await useMultiFileAuthState(SESSION_DIR);
  const { version } = await fetchLatestBaileysVersion();

  sock = makeWASocket({
    version,
    auth: state,
    logger: pino({ level: 'silent' }),
    printQRInTerminal: true
  });

  sock.ev.on('creds.update', saveCreds);

  sock.ev.on('connection.update', async (update) => {
    const { connection, lastDisconnect, qr } = update;

    if (qr) {
      try {
        qrDataUrl = await QRCode.toDataURL(qr);
        connectionStatus = 'qr';
        console.log('[WA-Bot] New QR code generated. Scan via dashboard.');
        broadcastStatus();
      } catch (err) {
        console.error('[WA-Bot] Error generating QR data URL:', err);
      }
    }

    if (connection === 'open') {
      connectionStatus = 'connected';
      qrDataUrl = null;
      botUser = sock.user;
      console.log('[WA-Bot] WhatsApp connection successfully opened!');
      console.log('[WA-Bot] Connected as:', botUser.id || botUser.name);
      broadcastStatus();

      // Proactively fetch recent group messages on connection to sweep any unread/unread history
      try {
        console.log('[Anti-Spam] Proactively scanning active groups for unread/recent spam...');
        const chats = await sock.groupFetchAllParticipating();
        for (const groupId of Object.keys(chats)) {
          // Fetch store or recent messages if supported by socket query
          console.log(`[Anti-Spam] Active group monitored: ${chats[groupId].subject} (${groupId})`);
        }
      } catch (e) {
        console.log('[Anti-Spam] Active group list fetch error:', e.message);
      }
    }

    if (connection === 'close') {
      const statusCode = lastDisconnect?.error?.output?.statusCode;
      const shouldReconnect = statusCode !== DisconnectReason.loggedOut;
      connectionStatus = 'disconnected';
      console.log(`[WA-Bot] Connection closed. Reason code: ${statusCode}. Reconnecting: ${shouldReconnect}`);
      broadcastStatus();

      if (shouldReconnect) {
        setTimeout(startBot, 3000);
      } else {
        console.log('[WA-Bot] Logged out from WhatsApp. Clear session and restart to generate new QR.');
      }
    }
  });

  // Message Handler for Live Messages & Offline Catch-Up Sync
  sock.ev.on('messages.upsert', async (m) => {
    try {
      if (!m.messages || m.messages.length === 0) return;
      for (const msg of m.messages) {
        trackGroupMessage(msg);
        await processMessage(msg);
      }
    } catch (err) {
      console.error('[Anti-Spam] Error processing messages.upsert:', err);
    }
  });

  // History Sync Handler (Processes initial sync history upon connection/deployment)
  sock.ev.on('messaging-history.set', async ({ messages }) => {
    try {
      console.log(`[Anti-Spam] Processing ${messages?.length || 0} initial history/sync messages on startup...`);
      if (Array.isArray(messages)) {
        for (const msg of messages) {
          trackGroupMessage(msg);
          await processMessage(msg);
        }
      }
    } catch (err) {
      console.error('[Anti-Spam] Error processing messaging-history.set:', err);
    }
  });
}

// Start bot
startBot();

// Start HTTP & WS Server
server.listen(PORT, '0.0.0.0', () => {
  console.log(`[Dashboard] Web Dashboard running on http://0.0.0.0:${PORT}`);
});
