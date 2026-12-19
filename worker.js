// Cloudflare Worker: quiz / summary / flashcards / Q&A generator for lectures,
// using the free Gemini API, with KV caching and simple score tracking.
//
// SETUP:
// 1. Get a free Gemini key at https://aistudio.google.com/apikey
//    Settings -> Variables and Secrets -> add GEMINI_API_KEY (type: Secret)
// 2. Create a KV namespace (Storage & Databases -> KV -> Create, name it
//    anything e.g. "quiz-kv"), then bind it to this Worker:
//    Settings -> Bindings -> Add -> KV Namespace -> variable name: QUIZ_KV
// 3. Change ALLOWED_ORIGIN below to your app's real domain before going live.
// 4. In Firebase Console -> Authentication -> Sign-in method, enable the
//    "Anonymous" provider. The public quiz ("نتايجي") now signs each
//    visitor's device into Firebase anonymously (see quizAuth in
//    index.html) so save_score/get_scores can verify a real, unforgeable
//    per-device identity without requiring any login - if Anonymous sign-in
//    isn't enabled, those calls will fail with an auth error.

const ALLOWED_ORIGIN = 'https://justm.site';
const BUILD_VERSION = 'v6.39-helium';
let GEMINI_MODEL = 'gemini-2.5-flash'; // override without editing code: add a Worker variable GEMINI_MODEL (e.g. gemini-4-hydrogen)
const CACHE_TTL_SECONDS = 60 * 60 * 24 * 30; // 30 days

// V20.2.1 generated-video download:
// Set these as Cloudflare Worker Secrets (NOT client-side variables):
//   CLOUDINARY_CLOUD_NAME
//   CLOUDINARY_API_KEY
//   CLOUDINARY_API_SECRET
// The generated-video upload endpoint verifies a real Firebase user before
// signing the Cloudinary upload, so the browser never receives the API secret.

// These two identify the Firebase project so this Worker can verify an
// admin's ID token itself (see verifyOwner below). The project ID is public.
// The API key is NOT in this file (this repo is public): it lives in a
// Cloudflare Secret named FIREBASE_WEB_API_KEY, read as env.FIREBASE_WEB_API_KEY.
// It is a separate server-side key restricted to the Identity Toolkit API only,
// not the browser key in the site's firebaseConfig.
// Settings -> Variables and Secrets -> add FIREBASE_WEB_API_KEY (type: Secret)
const FIREBASE_PROJECT_ID = 'hissgiza-8fa57';

// FIX (was the most serious issue in this file): get_ai_log / get_banned /
// ban_user / unban_user used to run with NO server-side check at all -
// anyone who found this Worker's URL could dump the student Q&A log
// (names + IPs + questions) or ban/unban any IP, entirely bypassing the
// admin login on the website. This function makes the Worker verify the
// caller for itself instead of trusting the client:
//   1) the caller must send "Authorization: Bearer <Firebase ID token>"
//   2) that token is checked against Firebase Auth itself (accounts:lookup)
//      to get the real signed-in uid - a forged/expired token fails here
//   3) that uid's admin_accounts/{uid} doc is read via the Firestore REST
//      API using the SAME token, so Firestore's own security rules (which
//      only let a user read their own admin_accounts doc) do the actual
//      enforcement - this Worker never needs its own service-account key
//   4) only a doc with role == "owner" is accepted, matching the fact
//      the admin dashboard already treats this whole section (aiUsageBox)
//      as owner-only
async function verifyOwner(request, env) {
  const authHeader = request.headers.get('Authorization') || '';
  const match = authHeader.match(/^Bearer (.+)$/);
  if (!match) return null;
  const idToken = match[1];
  if (!env || !env.FIREBASE_WEB_API_KEY) return null; // secret not configured -> deny

  let uid;
  try {
    const lookupRes = await fetch(
      `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${env.FIREBASE_WEB_API_KEY}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ idToken }),
      }
    );
    if (!lookupRes.ok) return null;
    const lookupData = await lookupRes.json();
    uid = lookupData.users && lookupData.users[0] && lookupData.users[0].localId;
  } catch (e) {
    return null;
  }
  if (!uid) return null;

  try {
    const docRes = await fetch(
      `https://firestore.googleapis.com/v1/projects/${FIREBASE_PROJECT_ID}/databases/(default)/documents/admin_accounts/${uid}`,
      { headers: { Authorization: `Bearer ${idToken}` } }
    );
    if (!docRes.ok) return null; // not an admin, or token doesn't match this uid's own doc
    const docData = await docRes.json();
    const role = docData.fields && docData.fields.role && docData.fields.role.stringValue;
    return { uid, role: role || 'admin' };
  } catch (e) {
    return null;
  }
}

// Verifies that the caller sent a genuine Firebase ID token issued by THIS
// project - accounts:lookup only succeeds for a real, currently-valid token,
// so this can't be forged the way a client-supplied name/id string could.
// Deliberately does NOT require any Firestore doc to exist for the uid:
// used for the public quiz-scoring endpoints (save_score/get_scores), which
// run on the no-login public lectures list and must also accept a device's
// anonymous Firebase identity, not just a real course/admin account.
async function verifyRealUser(request, env) {
  const authHeader = request.headers.get('Authorization') || '';
  const match = authHeader.match(/^Bearer (.+)$/);
  if (!match || !env || !env.FIREBASE_WEB_API_KEY) return null;
  const idToken = match[1];
  try {
    const lookupRes = await fetch(
      `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${env.FIREBASE_WEB_API_KEY}`,
      { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ idToken }) }
    );
    if (!lookupRes.ok) return null;
    const data = await lookupRes.json();
    const uid = data.users && data.users[0] && data.users[0].localId;
    return uid ? { uid } : null;
  } catch (e) {
    return null;
  }
}

function corsHeaders() {
  return {
    'Access-Control-Allow-Origin': ALLOWED_ORIGIN,
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    // Authorization is needed for the owner-only calls (get_ai_log, get_banned,
    // ban_user, unban_user): without it the browser's CORS preflight rejects the
    // request and the site just shows "Failed to fetch".
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-JustM-Action',
  };
}

function jsonResponse(obj, status) {
  return new Response(JSON.stringify(obj), {
    status: status || 200,
    headers: { 'Content-Type': 'application/json', ...corsHeaders() },
  });
}

async function sha256Hex(str) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function slug(s) {
  return (s || '').toString().trim().toLowerCase().replace(/\s+/g, '_').slice(0, 80);
}

// Simple per-IP rate limit backed by KV (approximate — KV reads/writes aren't
// atomic, so under heavy simultaneous load a few extra requests may slip
// through, but that's fine for our purpose of stopping one person from
// burning through the whole day's free Gemini quota alone).
const RATE_LIMIT_PER_MINUTE = 6;
const RATE_LIMIT_PER_DAY = 60;

// Per-student limits (by Firebase uid, incl. the device's anonymous identity) so
// people sharing one IP (campus Wi-Fi / mobile carrier NAT) don't eat each other's
// quota. A looser per-IP ceiling stays on top so scripts can't dodge limits by
// minting endless anonymous accounts.
const IP_CEILING_MULTIPLIER = 5;

async function bumpLimit(env, id, perMin, perDay) {
  const minuteKey = 'rl:min:' + id;
  const dayKey = 'rl:day:' + id;
  const [minuteRaw, dayRaw] = await Promise.all([env.QUIZ_KV.get(minuteKey), env.QUIZ_KV.get(dayKey)]);
  const minuteCount = minuteRaw ? parseInt(minuteRaw) : 0;
  const dayCount = dayRaw ? parseInt(dayRaw) : 0;
  if (minuteCount >= perMin) return 'كتّرت الطلبات في دقيقة واحدة — استنى دقيقة وجرب تاني.';
  if (dayCount >= perDay) return 'وصلت للحد الأقصى من طلبات الذكاء الاصطناعي المسموحة لك اليوم — جرب تاني بكرة.';
  await Promise.all([
    env.QUIZ_KV.put(minuteKey, String(minuteCount + 1), { expirationTtl: 60 }),
    env.QUIZ_KV.put(dayKey, String(dayCount + 1), { expirationTtl: 60 * 60 * 24 }),
  ]);
  return null;
}

async function checkRateLimit(env, ip, uid) {
  if (!env.QUIZ_KV) return null; // fail open if KV unavailable
  if (uid) {
    const userMsg = await bumpLimit(env, 'u:' + uid, RATE_LIMIT_PER_MINUTE, RATE_LIMIT_PER_DAY);
    if (userMsg) return userMsg;
    if (!ip) return null;
    return await bumpLimit(env, ip, RATE_LIMIT_PER_MINUTE * IP_CEILING_MULTIPLIER, RATE_LIMIT_PER_DAY * IP_CEILING_MULTIPLIER);
  }
  if (!ip) return null;
  return await bumpLimit(env, ip, RATE_LIMIT_PER_MINUTE, RATE_LIMIT_PER_DAY);
}


// ---------------------------------------------------------------------------
// Course-video analysis (owner only). The courses Worker owns the private R2
// bucket, so this Worker never sees a raw R2 url: the owner's browser mints a
// short-lived stream token from the courses Worker and sends the resulting
// stream url here. Only that exact origin is ever fetched (no SSRF).
// ---------------------------------------------------------------------------
const COURSES_WORKER_ORIGIN = 'https://justm-courses.wolfiiiiiiiiiiii7.workers.dev';
const MAX_VIDEO_BYTES = 400 * 1024 * 1024;   // refuse anything larger
const BUFFER_VIDEO_BYTES = 50 * 1024 * 1024; // <= this: buffer, > this: stream
const GEMINI_FILES_BASE = 'https://generativelanguage.googleapis.com';

function isAllowedVideoUrl(u) {
  try {
    const url = new URL(u);
    return url.origin === COURSES_WORKER_ORIGIN && url.searchParams.get('action') === 'stream';
  } catch (e) { return false; }
}

// Plain-text Gemini call (callGemini forces JSON output).
// Bump a mode's version whenever its prompt changes: cached results are keyed
// by content + mode only, so without this the OLD cached answer keeps being served.
// ---- owner-only "JustM summary designer": text/photos of a lecture -> structured study sheet ----
const DESIGN_SUMMARY_SCHEMA = {
  type: 'OBJECT',
  properties: {
    title: { type: 'STRING' },
    subtitle: { type: 'STRING' },
    lecture_line: { type: 'STRING' },
    sections: {
      type: 'ARRAY',
      items: {
        type: 'OBJECT',
        properties: {
          label: { type: 'STRING' },
          title: { type: 'STRING' },
          blocks: {
            type: 'ARRAY',
            items: {
              type: 'OBJECT',
              properties: {
                type: { type: 'STRING' },
                title: { type: 'STRING' },
                badge: { type: 'STRING' },
                text: { type: 'STRING' },
                items: { type: 'ARRAY', items: { type: 'STRING' } },
                numbered: { type: 'BOOLEAN' },
                formula: { type: 'STRING' },
                table: {
                  type: 'OBJECT',
                  properties: {
                    headers: { type: 'ARRAY', items: { type: 'STRING' } },
                    rows: { type: 'ARRAY', items: { type: 'ARRAY', items: { type: 'STRING' } } }
                  }
                }
              },
              required: ['type']
            }
          }
        },
        required: ['title', 'blocks']
      }
    }
  },
  required: ['title', 'sections']
};

const PROMPT_VERSIONS = { video_script: '5', video_explain: '36', video_brain: '3' };

// v6.10: several Gemini keys with instant failover. Add secrets GEMINI_API_KEY, GEMINI_API_KEY_2 ... GEMINI_API_KEY_20
// When one key answers 429 (quota) or 401/403 (rejected), the SAME request is retried at once on the next key.
// A key that just failed is skipped for a while. Calls that reference an uploaded file (Files API) stay on the first key,
// because uploaded files belong to the key/project that uploaded them.
const GEMINI_KEY_COOLDOWN = {};
function geminiKeys(env) {
  const out = [];
  const names = ['GEMINI_API_KEY'];
  for (let n = 2; n <= 20; n++) names.push('GEMINI_API_KEY_' + n);
  names.forEach((nm) => {
    const v = String((env && env[nm]) || '').trim();
    if (v && out.indexOf(v) < 0) out.push(v);
  });
  return out;
}

// v6.38: tiny in-memory event log + per-key usage, shown in the app's «التحديثات» panel (approximate: it lives in this Worker instance only)
const GEMINI_EVENTS = [];
let GEMINI_EV_SEQ = 0;
const GEMINI_KEY_USES = {};
const GEMINI_KEY_WHY = {};
function gEv(icon, msg) { GEMINI_EVENTS.push({ q: ++GEMINI_EV_SEQ, t: Date.now(), i: icon, m: msg }); if (GEMINI_EVENTS.length > 300) GEMINI_EVENTS.splice(0, GEMINI_EVENTS.length - 300); }
function keysSnapshot(env) {
  const all = geminiKeys(env), now = Date.now();
  return {
    total: all.length, slots: 20, ready: all.filter((k) => (GEMINI_KEY_COOLDOWN[k] || 0) <= now).length,
    keys: all.map((k, i) => {
      const cd = GEMINI_KEY_COOLDOWN[k] || 0;
      return { n: i + 1, tail: k.slice(-4), state: cd > now ? (GEMINI_KEY_WHY[k] || 'rate') : 'ok', cool_secs: cd > now ? Math.ceil((cd - now) / 1000) : 0, uses: GEMINI_KEY_USES[k] || 0 };
    })
  };
}
let GEMINI_RR_COUNTER = Math.floor(Math.random() * 1000);
// v6.32: ALL the keys behave like ONE big key.
//  - healthy keys are used in rotation (the load is spread, no single key hits its per-minute limit first);
//  - the moment a key answers 429/401/403 the SAME request moves to the next key (nothing is cut);
//  - a limited key rests only as long as Google says (retryDelay), or ~20 min when it is the DAILY limit, instead of a blind minute;
//  - if every key is resting but one frees up within 25 s, the request waits for it and tries again instead of failing.
async function geminiFetch(env, url, init, canFailover) {
  const all = geminiKeys(env);
  if (!all.length) return fetch(url, init);
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  let res = null;
  for (let round = 0; round < 2; round++) {
    const now = Date.now();
    let keys;
    if (canFailover === false) keys = [all[0]];
    else {
      const live = all.filter((k) => (GEMINI_KEY_COOLDOWN[k] || 0) <= now), cooled = all.filter((k) => (GEMINI_KEY_COOLDOWN[k] || 0) > now).sort((x, y) => GEMINI_KEY_COOLDOWN[x] - GEMINI_KEY_COOLDOWN[y]);
      const r = live.length ? (GEMINI_RR_COUNTER++ % live.length) : 0;
      keys = live.slice(r).concat(live.slice(0, r), cooled);
    }
    for (let i = 0; i < keys.length; i++) {
      // v6.33: a Gemini call that never answers must end (it used to hang forever once the proxy's 100 s cut was removed)
      res = await fetch(url, { ...init, headers: { ...(init.headers || {}), 'x-goog-api-key': keys[i] }, signal: (typeof AbortSignal !== 'undefined' && AbortSignal.timeout) ? AbortSignal.timeout(150000) : undefined });
      if (res.ok) { GEMINI_KEY_USES[keys[i]] = (GEMINI_KEY_USES[keys[i]] || 0) + 1; return res; }
      if ([429, 401, 403].includes(res.status)) {
        let cd = res.status === 429 ? 60000 : 600000;
        try {
          const t = await res.clone().text();
          if (res.status === 429) {
            const m = /"retryDelay"\s*:\s*"(\d+(?:\.\d+)?)s"/.exec(t);
            if (/PerDay|per day|daily/i.test(t)) cd = 20 * 60000;
            else if (m) cd = Math.min(60000, Math.ceil(parseFloat(m[1]) * 1000) + 500);
          }
        } catch (_) {}
        GEMINI_KEY_COOLDOWN[keys[i]] = Date.now() + cd;
        GEMINI_KEY_WHY[keys[i]] = res.status === 429 ? (cd >= 20 * 60000 ? 'day' : 'rate') : 'auth';
        gEv(res.status === 429 ? (cd >= 20 * 60000 ? '🔴' : '🟡') : '⛔', 'مفتاح #' + (all.indexOf(keys[i]) + 1) + ' ' + (res.status === 429 ? (cd >= 20 * 60000 ? 'خلصت حصته اليومية' : 'وصل حد الدقيقة (راحة ' + Math.round(cd / 1000) + ' ث)') : 'اترفض (' + res.status + ')'));
        if (i < keys.length - 1) { gEv('🔁', 'انتقلت للمفتاح #' + (all.indexOf(keys[i + 1]) + 1)); continue; } // next key, same request
      } else if (i < keys.length - 1 && res.status >= 500 && canFailover !== false && keys.length > 1 && i < 1) {
        continue; // one retry on another key for a server-side hiccup
      } else return res;
    }
    // every key said no (429 / auth). If one comes back within 25 s, wait for it once.
    if (res && res.status === 429 && round === 0 && canFailover !== false) {
      const soonest = Math.min.apply(null, all.map((k) => (GEMINI_KEY_COOLDOWN[k] || 0))) - Date.now();
      if (soonest <= 25000) { gEv('⏳', 'كل المفاتيح في راحة — مستني أقرب مفتاح ' + Math.ceil(Math.max(300, soonest) / 1000) + ' ث'); await sleep(Math.max(300, soonest + 200)); continue; }
    }
    return res;
  }
  return res;
}

async function callGeminiText(env, parts) {
  const apiUrl = `https://generativelanguage.googleapis.com/v1beta/models/${GEMINI_MODEL}:generateContent`;
  const textBody = JSON.stringify({ contents: [{ role: 'user', parts }] });
  const r = await geminiFetch(env, apiUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: textBody,
  }, !/fileData|file_data|fileUri|file_uri/.test(textBody));
  if (!r.ok) {
    const err = new Error('Gemini API error: ' + (await r.text()));
    err.status = r.status;
    throw err;
  }
  const data = await r.json();
  const blockReason = data.promptFeedback && data.promptFeedback.blockReason;
  if (blockReason) { const err = new Error('Gemini blocked this content (' + blockReason + ')'); err.status = 422; throw err; }
  const text = (data.candidates && data.candidates[0] && data.candidates[0].content &&
    data.candidates[0].content.parts && data.candidates[0].content.parts.map((p) => p.text || '').join('\n')) || '';
  if (!text.trim()) { const err = new Error('الذكاء الاصطناعي رجّع رد فاضي، جرّب تاني.'); err.status = 502; throw err; }
  return text.trim();
}

// Uploads the video to Gemini's Files API (resumable protocol) and waits
// until it is ACTIVE. Returns { name, uri, mimeType }.
async function uploadVideoToGemini(env, videoRes, displayName, opts) {
  const mimeType = (videoRes.headers.get('Content-Type') || 'video/mp4').split(';')[0] || 'video/mp4';
  let size = parseInt(videoRes.headers.get('Content-Length') || '0', 10);
  let buffered = null;
  if (!size || size <= BUFFER_VIDEO_BYTES) {
    buffered = await videoRes.arrayBuffer();
    size = buffered.byteLength;
  }
  if (!size) throw Object.assign(new Error('الفيديو فاضي أو مش متاح.'), { status: 422 });
  if (size > MAX_VIDEO_BYTES) throw Object.assign(new Error('الفيديو كبير أوي على التحليل (أكتر من 400MB).'), { status: 413 });

  const startRes = await fetch(`${GEMINI_FILES_BASE}/upload/v1beta/files`, {
    method: 'POST',
    headers: {
      'x-goog-api-key': env.GEMINI_API_KEY,
      'X-Goog-Upload-Protocol': 'resumable',
      'X-Goog-Upload-Command': 'start',
      'X-Goog-Upload-Header-Content-Length': String(size),
      'X-Goog-Upload-Header-Content-Type': mimeType,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ file: { display_name: displayName } }),
  });
  const uploadUrl = startRes.headers.get('x-goog-upload-url');
  if (!startRes.ok || !uploadUrl) {
    throw Object.assign(new Error('تعذّر بدء رفع الفيديو لـ Gemini: ' + (await startRes.text())), { status: 502 });
  }

  let body;
  if (buffered) {
    body = buffered;
  } else {
    const { readable, writable } = new FixedLengthStream(size);
    videoRes.body.pipeTo(writable); // runs concurrently with the upload fetch
    body = readable;
  }
  const upRes = await fetch(uploadUrl, {
    method: 'POST',
    headers: {
      'Content-Length': String(size),
      'X-Goog-Upload-Offset': '0',
      'X-Goog-Upload-Command': 'upload, finalize',
    },
    body,
  });
  if (!upRes.ok) throw Object.assign(new Error('فشل رفع الفيديو لـ Gemini: ' + (await upRes.text())), { status: 502 });
  const upData = await upRes.json();
  let file = upData.file;
  if (!file || !file.name) throw Object.assign(new Error('رد غير متوقع من رفع الفيديو.'), { status: 502 });

  if (opts && opts.wait === false) {
    return { name: file.name, uri: file.uri, mimeType: file.mimeType || mimeType, state: file.state };
  }

  // wait for processing
  const deadline = Date.now() + 120000;
  while (file.state === 'PROCESSING' && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 3000));
    const st = await fetch(`${GEMINI_FILES_BASE}/v1beta/${file.name}`, { headers: { 'x-goog-api-key': env.GEMINI_API_KEY } });
    if (st.ok) file = await st.json();
  }
  if (file.state !== 'ACTIVE') throw Object.assign(new Error('Gemini لسه مخلصش معالجة الفيديو، جرّب تاني بعد شوية.'), { status: 504 });
  return { name: file.name, uri: file.uri, mimeType: file.mimeType || mimeType };
}

async function deleteGeminiFile(env, name) {
  try {
    await fetch(`${GEMINI_FILES_BASE}/v1beta/${name}`, { method: 'DELETE', headers: { 'x-goog-api-key': env.GEMINI_API_KEY } });
  } catch (e) { /* best effort - files auto-expire after 48h anyway */ }
}

// Board-only schema (v6.3): `board` and each block's `say` are REQUIRED so the model cannot fall back to plain cards.
const BOARD_ITEM_SCHEMA = { type: 'OBJECT', properties: { icon: { type: 'STRING' }, label: { type: 'STRING' }, text: { type: 'STRING' }, eq: { type: 'STRING' }, say: { type: 'STRING' } }, required: ['label', 'say'] };
const BOARD_BLOCK_SCHEMA = {
  type: 'OBJECT',
  properties: {
    type: { type: 'STRING' },
    icon: { type: 'STRING' },
    title: { type: 'STRING' },
    badge: { type: 'STRING' },
    text: { type: 'STRING' },
    say: { type: 'STRING' },
    say2: { type: 'STRING' },
    row_say: { type: 'ARRAY', items: { type: 'STRING' } },
    formula: { type: 'STRING' },
    items: { type: 'ARRAY', items: BOARD_ITEM_SCHEMA },
    table: { type: 'OBJECT', properties: { headers: { type: 'ARRAY', items: { type: 'STRING' } }, rows: { type: 'ARRAY', items: { type: 'ARRAY', items: { type: 'STRING' } } } } },
    fill: {
      type: 'OBJECT',
      properties: {
        headers: { type: 'ARRAY', items: { type: 'STRING' } },
        rows_before: { type: 'ARRAY', items: { type: 'ARRAY', items: { type: 'STRING' } } },
        rows_final: { type: 'ARRAY', items: { type: 'ARRAY', items: { type: 'STRING' } } },
        steps: { type: 'ARRAY', items: { type: 'OBJECT', properties: { col: { type: 'NUMBER' }, label: { type: 'STRING' }, formula: { type: 'STRING' }, cells: { type: 'ARRAY', items: { type: 'STRING' } } } } }
      }
    }
  },
  required: ['type', 'title', 'say']
};
const BOARD_SCRIPT_SCHEMA = {
  type: 'OBJECT',
  properties: {
    title: { type: 'STRING' },
    scenes: {
      type: 'ARRAY',
      items: {
        type: 'OBJECT',
        properties: {
          title: { type: 'STRING' },
          section_label: { type: 'STRING' },
          source_image_index: { type: 'NUMBER' },
          board: { type: 'ARRAY', items: BOARD_BLOCK_SCHEMA }
        },
        required: ['title', 'board']
      }
    }
  },
  required: ['title', 'scenes']
};

const VIDEO_SCRIPT_RESPONSE_SCHEMA = {
  type: 'OBJECT',
  properties: {
    title: { type: 'STRING' },
    language: { type: 'STRING' },
    brain: {
      type: 'OBJECT',
      properties: {
        topic: { type: 'STRING' },
        sections: { type: 'ARRAY', items: { type: 'STRING' } },
        definitions: { type: 'ARRAY', items: { type: 'STRING' } },
        lists: { type: 'ARRAY', items: { type: 'STRING' } },
        formulas: { type: 'ARRAY', items: { type: 'STRING' } },
        examples: { type: 'ARRAY', items: { type: 'STRING' } },
        tables: { type: 'ARRAY', items: { type: 'STRING' } },
        warnings: { type: 'ARRAY', items: { type: 'STRING' } }
      }
    },
    scenes: {
      type: 'ARRAY',
      items: {
        type: 'OBJECT',
        properties: {
          title: { type: 'STRING' },
          section_label: { type: 'STRING' },
          on_screen: { type: 'STRING' },
          bullets: { type: 'ARRAY', items: { type: 'STRING' } },
          narration: { type: 'STRING' },
          duration: { type: 'NUMBER' },
          kind: { type: 'STRING' },
          example: { type: 'BOOLEAN' },
          source_anchor: { type: 'STRING' },
          source_facts: { type: 'ARRAY', items: { type: 'STRING' } },
          source_image_index: { type: 'NUMBER' },
          visual_type: { type: 'STRING' },
          visual_focus: { type: 'STRING' },
          emphasis: { type: 'ARRAY', items: { type: 'STRING' } },
          draw_steps: { type: 'ARRAY', items: { type: 'STRING' } },
          calc_steps: {
            type: 'ARRAY',
            items: { type: 'OBJECT', properties: { label: { type: 'STRING' }, formula: { type: 'STRING' }, numbers: { type: 'STRING' }, result: { type: 'STRING' } } }
          },
          problem: {
            type: 'OBJECT',
            properties: {
              statement: { type: 'STRING' },
              requirement: { type: 'STRING' },
              final: { type: 'STRING' },
              tables: {
                type: 'ARRAY',
                items: {
                  type: 'OBJECT',
                  properties: {
                    title: { type: 'STRING' },
                    headers: { type: 'ARRAY', items: { type: 'STRING' } },
                    rows: { type: 'ARRAY', items: { type: 'ARRAY', items: { type: 'STRING' } } }
                  }
                }
              },
              answers: {
                type: 'ARRAY',
                items: { type: 'OBJECT', properties: { label: { type: 'STRING' }, formula: { type: 'STRING' }, numbers: { type: 'STRING' }, result: { type: 'STRING' } } }
              }
            }
          },
          board: {
            type: 'ARRAY',
            items: {
              type: 'OBJECT',
              properties: {
                type: { type: 'STRING' },
                title: { type: 'STRING' },
                badge: { type: 'STRING' },
                text: { type: 'STRING' },
                say: { type: 'STRING' },
                say2: { type: 'STRING' },
                formula: { type: 'STRING' },
                items: {
                  type: 'ARRAY',
                  items: { type: 'OBJECT', properties: { label: { type: 'STRING' }, text: { type: 'STRING' }, eq: { type: 'STRING' }, say: { type: 'STRING' } } }
                },
                table: {
                  type: 'OBJECT',
                  properties: {
                    headers: { type: 'ARRAY', items: { type: 'STRING' } },
                    rows: { type: 'ARRAY', items: { type: 'ARRAY', items: { type: 'STRING' } } }
                  }
                },
                fill: {
                  type: 'OBJECT',
                  properties: {
                    headers: { type: 'ARRAY', items: { type: 'STRING' } },
                    rows_before: { type: 'ARRAY', items: { type: 'ARRAY', items: { type: 'STRING' } } },
                    rows_final: { type: 'ARRAY', items: { type: 'ARRAY', items: { type: 'STRING' } } },
                    steps: {
                      type: 'ARRAY',
                      items: { type: 'OBJECT', properties: { col: { type: 'NUMBER' }, label: { type: 'STRING' }, formula: { type: 'STRING' }, cells: { type: 'ARRAY', items: { type: 'STRING' } } } }
                    }
                  }
                }
              }
            }
          },
          solution_steps: {
            type: 'ARRAY',
            items: { type: 'OBJECT', properties: { step: { type: 'STRING' }, why: { type: 'STRING' }, calculation: { type: 'STRING' } } }
          },
          diagram: {
            type: 'OBJECT',
            properties: {
              center: { type: 'STRING' },
              nodes: { type: 'ARRAY', items: { type: 'STRING' } },
              relations: { type: 'ARRAY', items: { type: 'STRING' } }
            }
          },
          table: {
            type: 'OBJECT',
            properties: {
              headers: { type: 'ARRAY', items: { type: 'STRING' } },
              rows: { type: 'ARRAY', items: { type: 'ARRAY', items: { type: 'STRING' } } }
            }
          }
        },
        required: ['title', 'on_screen', 'bullets', 'narration', 'duration', 'kind', 'example']
      }
    }
  },
  required: ['title', 'language', 'scenes']
};

function extractJsonObject(text) {
  const cleaned = String(text || '').replace(/```json|```/gi, '').trim();
  try { return JSON.parse(cleaned); } catch (_) {}
  // If Gemini wrapped the JSON in a sentence, find the largest balanced object.
  let start = -1, depth = 0, inString = false, escaped = false, candidate = '';
  for (let i = 0; i < cleaned.length; i++) {
    const ch = cleaned[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') { inString = true; continue; }
    if (ch === '{') { if (depth === 0) start = i; depth++; }
    else if (ch === '}' && depth > 0) { depth--; if (depth === 0 && start >= 0) { candidate = cleaned.slice(start, i + 1); try { return JSON.parse(candidate); } catch (_) { start = -1; candidate = ''; } } }
  }
  const err = new Error('رد الذكاء الاصطناعي جه بشكل غير مفهوم، جرّب تاني.');
  err.status = 502;
  err.rawPreview = cleaned.slice(0, 1200);
  throw err;
}

const GEMINI_FALLBACK_MODEL_DEFAULT = 'gemini-3.5-flash-lite';

// Health of the Gemini key as seen by real calls + the ping below (cached in KV for ~45s).
function classifyAiHealth(status, errText) {
  const t = String(errText || '');
  if (status === 200) return { state: 'available', reason: '' };
  if (status === 429 || /RESOURCE_EXHAUSTED|quota/i.test(t)) return { state: 'unavailable', reason: 'quota' };
  if (status === 400 && /API key|API_KEY_INVALID/i.test(t)) return { state: 'unavailable', reason: 'key' };
  if (status === 401 || status === 403) return { state: 'unavailable', reason: 'key' };
  if (status === 0) return { state: 'unavailable', reason: 'network' };
  if ([500, 502, 503, 504, 524].includes(status)) return { state: 'busy', reason: 'overloaded' };
  return { state: 'unavailable', reason: 'error' };
}
async function recordAiHealth(env, ok, status, errText) {
  try {
    if (!env.QUIZ_KV) return;
    const c = classifyAiHealth(ok ? 200 : status, errText);
    await env.QUIZ_KV.put('ai_health', JSON.stringify({ t: Date.now(), state: c.state, reason: c.reason, status: status || 0 }), { expirationTtl: 3600 });
  } catch (_) {}
}


// ---- v6.4: one spoken line per TABLE ROW --------------------------------
// Before, a whole table had a single optional `say2` beat, so the model skipped most cells and the app
// revealed the rows at a fixed pace unrelated to what was being said. Now every table row has its own
// spoken line (`row_say`), becomes its own narration beat, and the app shows each row exactly while
// that line is spoken.
const ITEM_SAY_SCHEMA = {
  type: 'OBJECT',
  properties: {
    items: {
      type: 'ARRAY',
      items: {
        type: 'OBJECT',
        properties: { id: { type: 'STRING' }, say: { type: 'STRING' } },
        required: ['id', 'say']
      }
    }
  },
  required: ['items']
};
const MNEMONIC_SCHEMA = {
  type: 'OBJECT',
  properties: {
    tricks: {
      type: 'ARRAY',
      items: { type: 'OBJECT', properties: { id: { type: 'STRING' }, text: { type: 'STRING' }, say: { type: 'STRING' } }, required: ['id', 'text', 'say'] }
    }
  },
  required: ['tricks']
};
const ENRICH_SCHEMA = {
  type: 'OBJECT',
  properties: { beats: { type: 'ARRAY', items: { type: 'OBJECT', properties: { id: { type: 'STRING' }, say: { type: 'STRING' }, hl: { type: 'STRING' } }, required: ['id', 'say'] } } },
  required: ['beats']
};
const TABLE_ROW_SAY_SCHEMA = {
  type: 'OBJECT',
  properties: {
    tables: {
      type: 'ARRAY',
      items: {
        type: 'OBJECT',
        properties: { id: { type: 'STRING' }, row_say: { type: 'ARRAY', items: { type: 'STRING' } } },
        required: ['id', 'row_say']
      }
    }
  },
  required: ['tables']
};

// v6.6: shorten at a word boundary (a plain .slice() cut the board text in the middle of a word, e.g. "والمنت")
function cutAtWord(v, n) {
  const t = String(v == null ? '' : v);
  if (t.length <= n) return t;
  const head = t.slice(0, n);
  const sp = head.lastIndexOf(' ');
  return (sp > n * 0.6 ? head.slice(0, sp) : head).trim();
}

function cleanSayText(v, n) {
  return String(v == null ? '' : v).replace(/¶/g, ' ').replace(/\[\[|\]\]/g, '').replace(/\*\*/g, '').replace(/[#`<>]/g, '').trim().slice(0, n || 600);
}

// The rows of a board table exactly as the sanitiser below keeps them (max 14 rows x 6 cols, empty rows dropped),
// so the number of spoken lines always equals the number of rows the app will draw.
function boardTableRows(tb) {
  const g = tb && Array.isArray(tb.rows) ? tb.rows : [];
  return g.slice(0, 14).map((r) => (Array.isArray(r) ? r.slice(0, 6).map((c) => cleanSayText(c, 420)) : [])).filter((r) => r.length);
}

// Spoken line for one row built straight from its cells. Used only when the model gave no usable row_say
// (and the repair call failed), so every cell of the row is still read and nothing is skipped.
// v6.14: automatic review of the generated board against the source text (spelling, hamza, incomplete definitions, invented facts).
// The model returns only exact {find, replace} corrections, which are applied to on-screen text (never to the spoken lines, so beat timing stays aligned).
const REVIEW_SCHEMA = {
  type: 'OBJECT',
  properties: { corrections: { type: 'ARRAY', items: { type: 'OBJECT', properties: { find: { type: 'STRING' }, replace: { type: 'STRING' } }, required: ['find', 'replace'] } } },
  required: ['corrections']
};
const REVIEW_SKIP_KEYS = { say: 1, say2: 1, row_say: 1, narration: 1, icon: 1, type: 1, visual_type: 1, kind: 1, badge: 1 };
function collectBoardStrings(node, out, key) {
  if (typeof node === 'string') { if (!REVIEW_SKIP_KEYS[key] && node.trim().length >= 3) out.push(node); return; }
  if (Array.isArray(node)) { node.forEach((n) => collectBoardStrings(n, out, key)); return; }
  if (node && typeof node === 'object') Object.keys(node).forEach((k) => collectBoardStrings(node[k], out, k));
}
function applyCorrections(node, fixes, key) {
  if (typeof node === 'string') {
    if (REVIEW_SKIP_KEYS[key]) return node;
    let v = node;
    for (const f of fixes) if (v.indexOf(f.find) >= 0) v = v.split(f.find).join(f.replace);
    return v;
  }
  if (Array.isArray(node)) return node.map((n) => applyCorrections(n, fixes, key));
  if (node && typeof node === 'object') { const o = {}; Object.keys(node).forEach((k) => { o[k] = applyCorrections(node[k], fixes, k); }); return o; }
  return node;
}
async function reviewScenesAgainstSource(env, scenes, sourceText) {
  const src = String(sourceText || '').trim();
  if (!src || !Array.isArray(scenes) || !scenes.length) return { scenes, applied: 0 };
  const strings = [];
  scenes.forEach((sc, i) => { const arr = []; collectBoardStrings({ title: sc.title, on_screen: sc.on_screen, bullets: sc.bullets, board: sc.board, table: sc.table }, arr, ''); arr.forEach((t) => strings.push('[' + (i + 1) + '] ' + t)); });
  if (!strings.length) return { scenes, applied: 0 };
  const prompt =
    'أنت مراجع لغوي وعلمي دقيق. قارن النص المكتوب على سبورة فيديو تعليمي (القائمة الثانية) بنص المحاضرة الأصلي (القائمة الأولى)، وأخرج التصحيحات الضرورية فقط كأزواج {find, replace}. ' +
    'ابحث عن: (1) كلمة مكتوبة بحروف خاطئة أو همزة خاطئة أو حرف زائد أو ناقص أو مقلوب (مثل «العياند» بدل «العائد»)، (2) تعريف أو قانون ناقص أو مبتور يخل بالمعنى مقارنة بالمصدر، فكمّله بنص مختصر من المصدر (حتى 45 كلمة) وضع في find النص المبتور كاملًا كما هو، (3) معلومة أو رقم غير موجود في المصدر فصحّحه حسب المصدر. ' +
    'القواعد: find نص منسوخ حرفيًا من السبورة (كلمة أو عبارة قصيرة تكفي لتحديد الغلط، ولا تقل عن 3 حروف)، وreplace هو الصواب بنفس المصطلحات. لا تغيّر الأسلوب ولا تلخّص ولا تُعيد الصياغة، ولا تضف علامات [[ ]] ولا تحذفها. لو لا يوجد خطأ فأخرج corrections فارغة. أخرج JSON فقط.\n\n' +
    'نص المحاضرة الأصلي:\n' + src.slice(0, 60000) + '\n\nما هو مكتوب على السبورة:\n' + strings.join('\n').slice(0, 40000);
  let out = null;
  try {
    out = await callGemini(env, [{ text: prompt }], { maxOutputTokens: 8000, responseMimeType: 'application/json', responseSchema: REVIEW_SCHEMA, temperature: 0 });
  } catch (_) { return { scenes, applied: 0 }; }
  const fixes = (out && Array.isArray(out.corrections) ? out.corrections : [])
    .map((c) => ({ find: String((c && c.find) || ''), replace: String((c && c.replace) || '') }))
    .filter((c) => c.find.length >= 3 && c.find.length <= 600 && c.find !== c.replace && c.replace.trim())
    .slice(0, 60);
  if (!fixes.length) return { scenes, applied: 0 };
  return { scenes: applyCorrections(scenes, fixes, ''), applied: fixes.length };
}

// v6.8: words the TTS tends to misread (no diacritics). Add more pairs as you notice them.
const PRONUNCIATION_FIXES = [
  ['للأثمان', 'لِلأَثمَان'],
  ['الأثمان', 'الأَثمَان'],
  ['الائتمان', 'الإئتِمَان'],
  ['التضخم', 'التَّضَخُّم'],
  ['الآجلة', 'الآجِلَة'],
  ['الندرة النسبية', 'النُّدرَة النِّسبِيَّة'],
  ['الندرة', 'النُّدرَة'],
  ['النسبية', 'النِّسبِيَّة'],
  ['السيولة', 'السُّيُولَة'],
  ['العائد', 'العَائِد'],
  ['عكسية', 'عَكسِيَّة'],
  ['الادخار', 'الادِّخَار'],
  ['الاستثمار', 'الاستِثمَار'],
  ['الفائدة', 'الفَائِدَة'],
  ['الأصول', 'الأُصُول'],
  ['المقايضة', 'المُقَايَضَة'],
  ['الاحتياطي', 'الاحتِيَاطِي']
];
function fixPronunciation(t) {
  let out = String(t || '');
  const sorted = PRONUNCIATION_FIXES.slice().sort((x, y) => y[0].length - x[0].length);
  for (const [a, b] of sorted) out = out.split(a).join(b);
  return out;
}

function tableRowSayFallback(headers, row) {
  const hs = Array.isArray(headers) ? headers : [];
  const name = cleanSayText(row[0], 160);
  const bits = [];
  for (let c = 1; c < row.length; c++) {
    const v = cleanSayText(row[c], 400);
    if (!v) continue;
    const h = cleanSayText(hs[c], 80);
    bits.push((h ? h + ': ' : '') + v);
  }
  const line = [name, bits.join('. ')].filter(Boolean).join('. ');
  return line || 'ننتقل للصف التالي';
}

// ---- v6.20: the voice must NAME what it explains, and a memory trick must be spoken exactly as it is written ----
const NAME_STOP = new Set(['نظام', 'مكونات', 'تعريف', 'مفهوم', 'أنواع', 'انواع', 'بند', 'خطوة', 'الخطوة', 'الأول', 'الثاني', 'الثالث']);
function sigWords(label) {
  return String(label == null ? '' : label)
    .replace(/\[\[|\]\]/g, ' ')
    .replace(/[\u064B-\u065F\u0670\u0640]/g, '')
    .replace(/[^\u0600-\u06FFA-Za-z0-9\s]/g, ' ')
    .split(/\s+/)
    .map((w) => w.replace(/^(وال|بال|لل|ال|و)(?=.{3,})/, ''))
    .filter((w) => w.length >= 3 && !NAME_STOP.has(w) && !/^\d+$/.test(w));
}
// If the spoken line never mentions its item (it says "this system aims at..."), put the item's name in front of it.
function ensureNamed(label, say) {
  const ws = sigWords(label).slice(0, 3);
  const sn = String(say == null ? '' : say).replace(/[\u064B-\u065F\u0670\u0640]/g, '');
  if (!ws.length || !sn.trim()) return say;
  // a name of two or more words counts as said only if at least two of its words are said (one shared word like «مسؤول» is not enough)
  const hits = ws.filter((w) => sn.includes(w.slice(0, Math.min(w.length, 4)))).length;
  if (hits >= Math.min(2, ws.length)) return say;
  const name = String(label).replace(/\[\[|\]\]/g, '').replace(/^[\s\d٠-٩.\-–—)(:،]+/, '').trim();
  if (!name) return say;
  // «النظام ده» / «البند دي» / «هذه الخطوة» -> the real name, so the sentence stays natural instead of "name. generic sentence"
  const DEM = /(ال(?:نظام|بند|خطوة|نقطة|صف|عنصر|مرحلة|نوع|وظيفة|هدف|أسلوب|طريقة|خطة|تقرير))\s+(?:ده|دي|دا|دة|هذا|هذه|ذلك|تلك)(?![\u0600-\u06FF])/;
  if (DEM.test(String(say))) return String(say).replace(DEM, (m, noun) => (name.indexOf(noun.slice(2)) === 0 ? '«' + name + '»' : noun + ' «' + name + '»'));
  return name + '. ' + say;
}
// A spoken line that only re-reads the board («label. text» word for word) teaches nothing: detect it so it can be rewritten.
function sayCopiesBoard(label, text, say) {
  // filler the model puts in front of a copied line («أول هدف: هو ...», «النقطة التانية: إن ...») must not hide the copy
  const FILL = new Set(['اول', 'اولا', 'تاني', 'ثاني', 'تالت', 'ثالث', 'رابع', 'خامس', 'سادس', 'سابع', 'ثامن', 'الاول', 'الاولى', 'التانية', 'الثانية', 'التالتة', 'الثالثة', 'هدف', 'النقطة', 'الخاصية', 'هو', 'هي', 'ان', 'انها', 'انه', 'يعني', 'خد', 'بالك']);
  const norm = (v) => String(v == null ? '' : v).replace(/\[\[|\]\]/g, ' ').replace(/[\u064B-\u065F\u0670\u0640]/g, '').replace(/[أإآ]/g, 'ا').replace(/[^\u0600-\u06FFA-Za-z0-9\s]/g, ' ').split(/\s+/).filter((w) => w.length >= 2 && !FILL.has(w));
  const sw = norm(say);
  // a teacher's line about one item is 25-70 words; fewer than ~15 real words means it only repeats the board
  if (sw.length < 15) return true;
  const board = norm((label || '') + ' ' + (text || ''));
  const bw = new Set(board.map((w) => w.slice(0, 4)));
  if (!bw.size) return false;
  const shared = sw.filter((w) => bw.has(w.slice(0, 4))).length;
  return shared / sw.length >= 0.75 && sw.length <= Math.max(15, Math.round(board.length * 1.6));
}
function mnemonicKeywords(text) {
  const t = String(text == null ? '' : text).replace(/\[\[|\]\]/g, '');
  const eq = t.indexOf('=');
  if (eq < 0) return [];
  const left = t.slice(0, eq), colon = left.lastIndexOf(':');
  return (colon >= 0 ? left.slice(colon + 1) : left).split(/[،,;؛]/).map((w) => w.trim()).filter((w) => w.length >= 2).slice(0, 8);
}
// every keyword written on the board must be said (a board saying "موازن" while the voice says "خطط" confuses the student)
function noteSayMatchesText(text, say) {
  const kws = mnemonicKeywords(text);
  if (kws.length < 2) return true;
  const sn = String(say == null ? '' : say).replace(/[\u064B-\u065F\u0670\u0640]/g, '');
  return kws.every((k) => { const w = sigWords(k)[0] || k; return sn.includes(w.slice(0, Math.min(w.length, 4))); });
}
function readNoteAloud(text) {
  return 'تعالى نحفظها بحيلة بسيطة: ' + String(text == null ? '' : text).replace(/\[\[|\]\]/g, '').replace(/\s*=\s*/g, ' يعني ').trim();
}

// v6.21: the memory trick belongs RIGHT AFTER the list it helps to memorise, and its keywords must be the list's own words.
// (the model used to put it at the end of the scene, and once wrote «موازن» on the board where the list says «خطط»)
// v6.30: if the model highlighted nothing in a list, put the yellow highlighter on the most distinctive word of each item's name
// (the client highlights every occurrence of a marked word in the scene, so rare words are chosen).
function autoHighlightItems(board) {
  const all = [];
  board.forEach((b) => { if (!b) return; all.push(b.title || '', b.text || ''); (b.items || []).forEach((it) => all.push(it.label || '', it.text || '')); });
  const stemCount = {};
  sigWords(all.join(' ')).forEach((w) => { const k = w.slice(0, 4); stemCount[k] = (stemCount[k] || 0) + 1; });
  board.forEach((b) => {
    if (!b || !b.items || b.items.length < 2 || b.type === 'note') return;
    if (b.items.some((it) => /\[\[/.test((it.label || '') + (it.text || '')))) return;
    b.items.forEach((it) => {
      const lab = String(it.label || '');
      if (!lab) return;
      const cands = sigWords(lab).filter((w) => (stemCount[w.slice(0, 4)] || 0) <= 3);
      const w = cands[cands.length - 1];
      if (!w) return;
      // wrap the WHOLE written word (with its «ال»), because the client matches whole words
      const toks = lab.split(/(\s+)/);
      const ti = toks.findIndex((t) => t.trim() && sigWords(t)[0] === w);
      if (ti >= 0) { toks[ti] = '[[' + toks[ti] + ']]'; it.label = toks.join(''); }
    });
  });
}

// v6.35: semantic highlight colours (legend like the PDF): blue = concepts/features, green = components/laws, yellow/orange = goals & steps, red = warnings.
function colorizeBoard(board) {
  const CYCLE = ['b', 'g', 'o', 'p', 'y'];
  let li = 0;
  const wrap = (str, col, mix) => {
    let n = 0;
    return String(str || '').replace(/\[\[(?![ybgpor]:)([^\]]{1,80})\]\]/g, (_, t) => '[[' + (mix ? ['b', 'g', 'y', 'o'][n++ % 4] : col) + ':' + t + ']]');
  };
  board.forEach((b) => {
    if (!b || typeof b !== 'object') return;
    const title = String(b.title || '').replace(/\[\[|\]\]/g, '');
    let col = 'y', mix = false;
    if (b.type === 'warning') col = 'r';
    else if (b.type === 'formula') col = 'g';
    else if (b.type === 'note') col = 'y';
    else if (!(b.items && b.items.length >= 2) && b.type === 'definition') col = 'b';
    else if (!(b.items && b.items.length >= 2) && b.type === 'info') mix = true;
    else if (b.items && b.items.length >= 2) {
      if (/خصائص|مميزات|صفات|سمات|مفهوم|تعريف/.test(title)) col = 'b';
      else if (/مكونات|أنظمة|انظمة|عناصر|أنواع|انواع|فروع|تصنيف/.test(title)) col = 'g';
      else if (/أهداف|اهداف|وظائف|فوائد/.test(title)) col = 'o';
      else if (/خطوات|مراحل/.test(title)) col = 'b';
      else col = CYCLE[li++ % CYCLE.length];
    }
    if (b.text) b.text = wrap(b.text, col, mix);
    if (b.title) b.title = wrap(b.title, col, false);
    (b.items || []).forEach((it) => { if (it.label) it.label = wrap(it.label, col, false); if (it.text) it.text = wrap(it.text, col, false); });
  });
}
function placeAndFixMnemonics(board, bk) {
  const stem = (w) => (sigWords(w)[0] || String(w || '')).replace(/[\u064B-\u065F\u0670\u0640]/g, '').slice(0, 4);
  const isList = (b) => b && b.type !== 'note' && ((b.items && b.items.length >= 3) || (b.table && b.table.rows && b.table.rows.length >= 3));
  const listWords = (b) => ((b.items || []).map((it) => (it.label || '') + ' ' + (it.text || '')).join(' ') + ' ' + (b.table ? b.table.rows.map((r) => r.join(' ')).join(' ') : '') + ' ' + (b.title || ''));
  let guard = 0;
  for (let ni = 0; ni < board.length && guard++ < 40; ni++) {
    const n = board[ni];
    if (!n || n.type !== 'note' || !/حيلة|للحفظ/.test(String(n.title || '')) || !n.text) continue;
    const kws = mnemonicKeywords(n.text);
    let best = -1, bestScore = -1;
    board.forEach((b, bi) => {
      if (bi === ni || !isList(b)) return;
      const hay = listWords(b).replace(/[\u064B-\u065F\u0670\u0640]/g, '');
      const score = kws.filter((k) => hay.includes(stem(k))).length;
      // best keyword overlap wins; on a tie the list closest BEFORE the note wins, then the closest after
      const dist = bi < ni ? ni - bi : (ni - bi) * 4;
      const rank = score * 1000 - Math.abs(dist) - (bi > ni ? 50 : 0);
      if (rank > bestScore) { bestScore = rank; best = bi; }
    });
    if (best < 0) continue;
    const list = board[best];
    // (keywords are left as the model wrote them: they are shorthand like «خطط» for التخطيط, so auto-replacing them corrupts them)
    // 2) move it directly after its list
    const want = best < ni ? best + 1 : best;
    if (ni !== want) {
      board.splice(ni, 1);
      board.splice(best < ni ? best + 1 : best, 0, n);
      ni = -1; // rescan from the top; the note now sits next to its list so it will not move again
    }
    if (n.text && !noteSayMatchesText(n.text, n.say)) n.say = bk(readNoteAloud(n.text), 500);
  }
  return board;
}

// v6.22: known source/AI misspellings, and math symbols that must be SPOKEN as words (the voice used to read "50 - 30 =" literally)
const TYPO_FIXES = [[/التلفة/g, 'التكلفة'], [/بالتلفة/g, 'بالتكلفة'], [/تلفة/g, 'تكلفة']];
function fixTypos(v) { let t = String(v == null ? '' : v); TYPO_FIXES.forEach(([a, b]) => { t = t.replace(a, b); }); return t; }
function spokenMath(v) {
  let t = fixTypos(v);
  // headings that exist in the source file but are not something a teacher says
  t = t.replace(/القانون والتعويض الحسابي\s*[:：]?/g, 'القانون كده: ').replace(/الفهم والتفسير بالبلدي\s*[:：]?/g, 'يعني ببساطة: ').replace(/(^|[\s.])الناتج\s*[:：]/g, '$1فالناتج ');
  t = t.replace(/\(\s*%\s*\)/g, '').replace(/\s[−–-]\s/g, ' ناقص ').replace(/(\d)\s*−\s*(?=\d)/g, '$1 ناقص ').replace(/(\d[\d,.]*|\))\s*\+\s*(?=[\d(])/g, '$1 زائد ')
    .replace(/\s[×*xX]\s/g, ' في ').replace(/\s÷\s|\s\/\s/g, ' على ')
    .replace(/\s*=\s*(?=[\d(.\s]|$)/g, ' يساوي ').replace(/(\d)\s*%/g, '$1 في المية').replace(/(\d)\s*ج(?![\u0600-\u06FF])/g, '$1 جنيه').replace(/\(\s*|\s*\)/g, ' ');
  return t.replace(/\s{2,}/g, ' ').replace(/\s+([.،؟!])/g, '$1').trim();
}

const rowSayIsUsable = (t) => typeof t === 'string' && cleanSayText(t, 900).length >= 12;

// ---- v6.19: numbers audit (deterministic, no AI) ------------------------------------------------------
// 1) every `eq` made only of numbers and + - × ÷ ( ) % must be arithmetically true (catches wrong calculations),
// 2) numbers written in a table that never appear in the lecture text are listed as a soft note (a computed number is fine).
function evalArithmetic(expr) {
  const src = String(expr).replace(/\s+/g, '');
  let pos = 0;
  const peek = () => src[pos];
  const parseExpr = () => { let v = parseTerm(); while (peek() === '+' || peek() === '-') { const op = src[pos++]; const r = parseTerm(); v = op === '+' ? v + r : v - r; } return v; };
  const parseTerm = () => { let v = parseFactor(); while (peek() === '*' || peek() === '/') { const op = src[pos++]; const r = parseFactor(); v = op === '*' ? v * r : v / r; } return v; };
  const parseFactor = () => {
    if (peek() === '-') { pos++; return -parseFactor(); }
    if (peek() === '+') { pos++; return parseFactor(); }
    if (peek() === '(') { pos++; const v = parseExpr(); if (peek() !== ')') throw new Error('paren'); pos++; return v; }
    const m = /^\d+(?:\.\d+)?/.exec(src.slice(pos));
    if (!m) throw new Error('tok');
    pos += m[0].length;
    return parseFloat(m[0]);
  };
  try { const v = parseExpr(); return pos === src.length ? v : NaN; } catch (_) { return NaN; }
}

function checkEq(eq) {
  let t = String(eq == null ? '' : eq).replace(/[٠-٩]/g, (d) => '٠١٢٣٤٥٦٧٨٩'.indexOf(d)).replace(/٫/g, '.'); // Arabic-Indic digits first
  if (/[A-Za-z\u0600-\u06FF]/.test(t)) return null; // letters / words: cannot be checked
  while (/\d,\d{3}/.test(t)) t = t.replace(/(\d),(\d{3})/g, '$1$2');
  t = t.replace(/[×✕]/g, '*').replace(/÷/g, '/').replace(/[−–]/g, '-').replace(/≥/g, '>=').replace(/≤/g, '<=').replace(/٪/g, '%');
  const chain = (text) => {
    const parts = text.split(/(>=|<=|=|>|<)/);
    if (parts.length < 3) return null;
    const vals = [];
    for (let i = 0; i < parts.length; i += 2) { const v = evalArithmetic(parts[i]); if (!isFinite(v)) return null; vals.push(v); }
    for (let i = 0; i + 1 < vals.length; i++) {
      const rel = parts[2 * i + 1], a = vals[i], b = vals[i + 1];
      const tol = Math.max(0.011, 0.006 * Math.max(Math.abs(a), Math.abs(b)));
      const ok = rel === '=' ? Math.abs(a - b) <= tol : rel === '>' ? a > b : rel === '<' ? a < b : rel === '>=' ? a >= b - tol : a <= b + tol;
      if (!ok) return { bad: true, a: Math.round(a * 10000) / 10000, b: Math.round(b * 10000) / 10000 };
    }
    return { bad: false };
  };
  if (t.indexOf('%') < 0) return chain(t);
  // a "%" is ambiguous ("40% × 200" means ×0.4, but "... × 100 = 25%" is just a label): accept the equation if EITHER reading holds
  const asFraction = chain(t.replace(/(\d+(?:\.\d+)?)\s*%/g, '($1*0.01)'));
  const asLabel = chain(t.replace(/%/g, ''));
  if ((asFraction && !asFraction.bad) || (asLabel && !asLabel.bad)) return { bad: false };
  return asLabel || asFraction;
}

function auditBoardScenes(scenes, sourceText) {
  const issues = [];
  const norm = (v) => String(v == null ? '' : v).replace(/[٠-٩]/g, (d) => '٠١٢٣٤٥٦٧٨٩'.indexOf(d)).replace(/٫/g, '.').replace(/\[\[|\]\]/g, '').replace(/(\d),(?=\d{3}(?!\d))/g, '$1');
  const srcSet = new Set((norm(sourceText).match(/\d+(?:\.\d+)?/g) || []).map((x) => String(parseFloat(x))));
  const checkNums = srcSet.size >= 8;
  (Array.isArray(scenes) ? scenes : []).forEach((sc, si) => {
    let nNum = 0;
    const seen = new Set();
    (Array.isArray(sc && sc.board) ? sc.board : []).forEach((b) => {
      (Array.isArray(b.items) ? b.items : []).forEach((it) => {
        if (it && it.eq) {
          const r = checkEq(it.eq);
          if (r && r.bad) issues.push({ scene: si, kind: 'eq', msg: 'المعادلة «' + String(it.eq).slice(0, 80) + '» غير متسقة (' + r.a + ' مقابل ' + r.b + ')' });
        }
      });
      if (checkNums && b.table && Array.isArray(b.table.rows)) {
        b.table.rows.forEach((row) => (Array.isArray(row) ? row : []).forEach((cell) => {
          (norm(cell).match(/\d+(?:\.\d+)?/g) || []).forEach((tok) => {
            const v = parseFloat(tok);
            if (Number.isInteger(v) && v < 10) return; // row numbers / tiny counts are too common to check
            if (srcSet.has(String(v)) || seen.has(String(v)) || nNum >= 4) return;
            seen.add(String(v)); nNum++;
            issues.push({ scene: si, kind: 'num', msg: 'الرقم ' + tok + ' في جدول «' + String(b.title || '').slice(0, 40) + '» مش موجود في نص المحاضرة (لو رقم محسوب تجاهل الملاحظة)' });
          });
        }));
      }
    });
  });
  return issues.slice(0, 60);
}

async function callGemini(env, parts, extraConfig) {
  const urlFor = (m) => `https://generativelanguage.googleapis.com/v1beta/models/${m}:generateContent`;
  const fallbackModel = (env && env.GEMINI_FALLBACK_MODEL) || GEMINI_FALLBACK_MODEL_DEFAULT;
  let apiUrl = urlFor(GEMINI_MODEL), primaryErr = null;
  const config = Object.assign({ responseMimeType: 'application/json' }, extraConfig || {});
  // Gemini 4 models (hydrogen / neon / carbon) ignore or reject sampling settings (400 when out of range) -> never send them to those
  const NEWGEN = /gemini-(4|helium|hydrogen|neon|carbon|argon)/i; // new-generation models ignore or reject sampling settings
  if (NEWGEN.test(String(GEMINI_MODEL))) { delete config.temperature; delete config.topP; delete config.topK; }
  // new-generation models think a lot by default ("high"): a low level keeps each call fast enough for the 3-minute limit
  if (/gemini-(helium|hydrogen|neon|carbon)/i.test(String(GEMINI_MODEL)) && !config.thinkingConfig) config.thinkingConfig = { thinkingLevel: 'low' };
  const requestBody = JSON.stringify({
    contents: [{ role: 'user', parts }],
    generationConfig: config,
  });
  // the fallback model gets the same request without model-specific thinking settings
  const fbConfig = Object.assign({}, config); delete fbConfig.thinkingConfig;
  if (NEWGEN.test(String(fallbackModel))) { delete fbConfig.temperature; delete fbConfig.topP; delete fbConfig.topK; }
  const fallbackBody = JSON.stringify({ contents: [{ role: 'user', parts }], generationConfig: fbConfig });

  // Gemini/edge 502/503/504/524 errors are often transient. Retry a small,
  // bounded number of times before returning control to the saved video job.
  // Do not retry permanent 4xx errors (except temporary rate limiting).
  let apiResponse = null;
  let lastTransientStatus = 0;
  let useBody = requestBody, strippedOnce = false;
  const maxAttempts = 4; // 3 tries on the main model with growing waits, then 1 try on the fallback model
  const backoff = [1500, 4000, 0];
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    if (attempt === maxAttempts - 1) apiUrl = urlFor(fallbackModel);
    try {
      apiResponse = await geminiFetch(env, apiUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: attempt === maxAttempts - 1 ? fallbackBody : useBody,
      }, !/fileData|file_data|fileUri|file_uri/.test(String(requestBody)));
    } catch (networkError) {
      if (attempt + 1 >= maxAttempts) {
        throw Object.assign(new Error('تعذّر الاتصال بخدمة Gemini مؤقتًا. التقدم المحفوظ آمن؛ اضغط «استكمال» بعد قليل.'), { status: 503 });
      }
      await new Promise(resolve => setTimeout(resolve, backoff[attempt] || 900));
      continue;
    }
    if (apiResponse.ok) break;
    lastTransientStatus = apiResponse.status;
    if (apiResponse.status === 400 && !strippedOnce) {
      // a setting this model does not accept (thinking level, sampling ...): retry at once without them instead of failing
      let t400 = ''; try { t400 = await apiResponse.clone().text(); } catch (_) {}
      if (/thinking|temperature|topP|topK|unsupported|not supported|unknown name|Invalid JSON payload/i.test(t400)) { strippedOnce = true; useBody = fallbackBody; gEv('🛠️', 'الموديل رفض إعدادات (400) — بعيد المحاولة بدونها'); attempt--; continue; }
    }
    const retryable = [429, 500, 502, 503, 504, 524].includes(apiResponse.status);
    if (!retryable || attempt + 1 >= maxAttempts) break;
    // Consume body before retrying so the response connection can be released.
    try { primaryErr = { status: apiResponse.status, text: await apiResponse.text() }; } catch (_) {}
    await new Promise(resolve => setTimeout(resolve, (backoff[attempt] || 900) + (apiResponse.status === 429 ? 1500 : 0)));
  }

  if (!apiResponse || !apiResponse.ok) {
    let status = apiResponse ? apiResponse.status : lastTransientStatus;
    let errText = '';
    try { errText = apiResponse ? await apiResponse.text() : ''; } catch (_) {}
    if (primaryErr && apiUrl !== urlFor(GEMINI_MODEL)) { status = primaryErr.status; errText = primaryErr.text; }
    await recordAiHealth(env, false, status, errText);
    if (status === 524 || status === 504 || status === 502 || status === 503) {
      const err = new Error('خدمة Gemini اتأخرت أو انتهت مهلة الاتصال (HTTP ' + status + '). التقدم محفوظ؛ انتظر قليلًا ثم اضغط «استكمال» لإعادة المحاولة من المرحلة المتوقفة.');
      err.status = 503;
      err.upstreamStatus = status;
      throw err;
    }
    const err = new Error('Gemini API error: ' + (errText || ('HTTP ' + status)));
    err.status = status || 502;
    throw err;
  }

  const data = await apiResponse.json();

  // A genuine Gemini safety block (as opposed to a quota/network/parse
  // problem) - the ask handler is the only place that treats this as abuse.
  const blockReason = data.promptFeedback && data.promptFeedback.blockReason;
  const finishReason = data.candidates && data.candidates[0] && data.candidates[0].finishReason;
  if (blockReason || finishReason === 'SAFETY' || finishReason === 'PROHIBITED_CONTENT' || finishReason === 'BLOCKLIST') {
    const err = new Error('Gemini blocked this content (' + (blockReason || finishReason) + ')');
    err.safetyBlocked = true;
    throw err;
  }

  const rawText = (data.candidates && data.candidates[0] &&
    data.candidates[0].content && data.candidates[0].content.parts &&
    data.candidates[0].content.parts.map((p) => p.text || '').join('\n')) || '';
  return extractJsonObject(rawText);
}


async function sha1Hex(str) {
  const buf = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(str));
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function uploadGeneratedVideoToCloudinary(env, request) {
  const account = await verifyRealUser(request, env);
  if (!account) return jsonResponse({ error: 'unauthorized' }, 401);
  if (!env.CLOUDINARY_CLOUD_NAME || !env.CLOUDINARY_API_KEY || !env.CLOUDINARY_API_SECRET) {
    return jsonResponse({ error: 'CLOUDINARY generated-video secrets are not configured on the Worker.' }, 503);
  }
  const form = await request.formData();
  const file = form.get('file');
  const filename = String(form.get('filename') || 'ai-video.webm').slice(0, 180);
  if (!(file instanceof File)) return jsonResponse({ error: 'file is required' }, 400);
  if (file.size > 100 * 1024 * 1024) return jsonResponse({ error: 'الفيديو أكبر من الحد المسموح (100MB).' }, 413);
  const baseTs = Math.floor(Date.now() / 1000);
  const safeId = ('justm_ai_' + account.uid + '_' + baseTs).replace(/[^A-Za-z0-9_-]/g, '_').slice(0, 120);
  const folder = 'justm_ai_videos';
  // fl_attachment must live in the SAME transformation as the MP4 conversion:
  // it makes the WebView treat the URL as a download (not inline playback) and the
  // converted file is pre-built at upload time (no partial first-request transcode).
  const eagerOptions = ['fl_attachment,f_mp4,vc_h264,ac_aac', 'f_mp4,vc_h264,ac_aac', null];
  let data = {};
  let cloud = null;
  let usedEager = null;
  for (const eager of eagerOptions) {
    const timestamp = Math.floor(Date.now() / 1000);
    const params = (eager ? `eager=${eager}&` : '') + `folder=${folder}&public_id=${safeId}&timestamp=${timestamp}`;
    const signature = await sha1Hex(params + env.CLOUDINARY_API_SECRET);
    const up = new FormData();
    up.append('file', file, filename);
    up.append('api_key', env.CLOUDINARY_API_KEY);
    up.append('timestamp', String(timestamp));
    if (eager) up.append('eager', eager);
    up.append('folder', folder);
    up.append('public_id', safeId);
    up.append('signature', signature);
    cloud = await fetch(`https://api.cloudinary.com/v1_1/${env.CLOUDINARY_CLOUD_NAME}/video/upload`, { method: 'POST', body: up });
    data = await cloud.json().catch(() => ({}));
    if (cloud.ok && data.secure_url) { usedEager = eager; break; }
    // retry with a simpler option only when the failure looks transformation-related
    if (!/eager|transform|flag|invalid/i.test(String(data.error && data.error.message || ''))) break;
  }
  if (!cloud || !cloud.ok || !data.secure_url) return jsonResponse({ error: (data.error && data.error.message) || `Cloudinary upload failed (${cloud && cloud.status})` }, 502);
  const eagerUrl = data.eager && data.eager[0] && data.eager[0].secure_url;
  return jsonResponse({ ok: true, secure_url: eagerUrl || data.secure_url, converted: !!eagerUrl, bytes: file.size, filename });
}

// One-page summary saved next to a published video (rendered to PDF in the browser).
function cleanSummary(s) {
  if (!s || typeof s !== 'object' || !Array.isArray(s.sections)) return null;
  const str = (v, n) => String(v == null ? '' : v).replace(/[<>]/g, '').trim().slice(0, n || 300);
  const arr = (a, n) => (Array.isArray(a) ? a : []).slice(0, n).map((v) => str(v)).filter(Boolean);
  const sections = s.sections.slice(0, 30).map((c) => ({
    title: str(c && c.title, 160),
    points: arr(c && c.points, 14),
    tip: str(c && c.tip),
    mistake: str(c && c.mistake),
    q: str(c && c.q),
    a: str(c && c.a),
  })).filter((c) => c.title || c.points.length);
  return sections.length ? { title: str(s.title, 160), sections } : null;
}

// v6.25: Cloudflare answers 524 when a request has produced no response bytes for ~100 s. The explainer call (big AI script + passes) can take
// longer, so for video_explain the response STARTS at once and a blank keep-alive is sent every 12 s; the JSON follows at the end
// (JSON.parse ignores leading whitespace). A failing status can no longer be sent after the start, so it rides inside the body as __justm_status.
export default {
  async fetch(request, env, ctx) {
    let __m = '';
    if (request.method === 'POST' && !request.headers.get('X-JustM-Action')) {
      try { __m = String((await request.clone().json()).mode || ''); } catch (_) { __m = ''; }
    }
    if (__m === 'video_explain') {
      const ts = new TransformStream();
      const w = ts.writable.getWriter();
      const enc = new TextEncoder();
      const ka = setInterval(() => { w.write(enc.encode(' ')).catch(() => {}); }, 12000);
      const job = (async () => {
        try {
          // v6.33: hard deadline. Without it a stuck call kept the app on "analysing…" for ever (the keep-alive blanks hide the stall)
          const res = await Promise.race([
            handleRequest(request, env),
            new Promise((r) => setTimeout(() => r(null), 200000))
          ]);
          if (!res) { await w.write(enc.encode(JSON.stringify({ error: 'الـ AI اتأخر أكتر من اللازم (أكتر من 3 دقايق). التقدم المحفوظ آمن، اضغط «استكمال».', __justm_status: 504 }))); return; }
          let out = await res.text();
          if (res.status >= 400) {
            try { const o = JSON.parse(out); o.__justm_status = res.status; out = JSON.stringify(o); }
            catch (_) { out = JSON.stringify({ error: String(out).slice(0, 300), __justm_status: res.status }); }
          }
          await w.write(enc.encode(out));
        } catch (e) {
          try { await w.write(enc.encode(JSON.stringify({ error: String((e && e.message) || e).slice(0, 300), __justm_status: 500 }))); } catch (_) {}
        } finally {
          clearInterval(ka);
          try { await w.close(); } catch (_) {}
        }
      })();
      if (ctx && typeof ctx.waitUntil === 'function') ctx.waitUntil(job);
      return new Response(ts.readable, { status: 200, headers: { 'Content-Type': 'application/json', ...corsHeaders() } });
    }
    return handleRequest(request, env);
  }
};

const __handler = {
  async fetch(request, env) {
    if (env && env.GEMINI_MODEL) GEMINI_MODEL = String(env.GEMINI_MODEL).trim();
    if (request.method === 'OPTIONS') return new Response(null, { headers: corsHeaders() });
    if (request.method === 'GET') return new Response(JSON.stringify({ build: BUILD_VERSION, video_explain_prompt: PROMPT_VERSIONS.video_explain }), { headers: { ...corsHeaders(), 'Content-Type': 'application/json' } });
    if (request.method !== 'POST') return new Response('Method not allowed', { status: 405, headers: corsHeaders() });

    if (request.headers.get('X-JustM-Action') === 'generated_video_upload') {
      return uploadGeneratedVideoToCloudinary(env, request);
    }

    let body;
    try { body = await request.json(); }
    catch (e) { return jsonResponse({ error: 'invalid JSON body' }, 400); }

    const mode = body.mode || 'quiz';

    try {
      // ---- score tracking: authenticated course users only ----
      // Never trust a client-supplied student name as the identity. Scores are
      // now keyed by the verified Firebase UID, so one student cannot request
      // another student's history by changing {student: ...}.
      if (mode === 'save_score' || mode === 'get_scores') {
        const account = await verifyRealUser(request, env);
        if (!account) return jsonResponse({ error: 'unauthorized: invalid or missing identity token' }, 401);

        const key = 'scores:' + account.uid;
        if (mode === 'get_scores') {
          const raw = await env.QUIZ_KV.get(key);
          return jsonResponse({ scores: raw ? JSON.parse(raw) : [] });
        }

        const subject = String(body.subject || '').trim().slice(0, 200);
        const lecture = String(body.lecture || '').trim().slice(0, 300);
        const difficulty = ['easy', 'medium', 'hard'].includes(body.difficulty) ? body.difficulty : '';
        const score = Number(body.score);
        const total = Number(body.total);
        if (!Number.isFinite(score) || !Number.isFinite(total) || total <= 0 || score < 0 || score > total) {
          return jsonResponse({ error: 'invalid score' }, 400);
        }

        let existingRaw;
        try { existingRaw = await env.QUIZ_KV.get(key); } catch (e) {
          return jsonResponse({ error: 'score storage unavailable' }, 503);
        }
        let list = [];
        try { list = existingRaw ? JSON.parse(existingRaw) : []; } catch (e) { list = []; }
        if (!Array.isArray(list)) list = [];
        list.push({ subject, lecture, score, total, difficulty, at: Date.now() });
        try {
          await env.QUIZ_KV.put(key, JSON.stringify(list.slice(-100)));
        } catch (e) {
          return jsonResponse({ error: 'score storage unavailable' }, 503);
        }
        return jsonResponse({ ok: true });
      }

      // ---- admin: AI usage log + ban list ----
      const requestIp = request.headers.get('CF-Connecting-IP') || 'unknown';

      // video_explain/video_tts accept anonymous device identity too; owner-only
      // operations below still require verifyOwner. Rate limiting remains active.

      // ---- published AI explainer videos: the owner generates + publishes once, students only watch ----
      const PUBVID_PREFIX = 'pubvid:';
      const MAX_PUBLISHED_PER_LECTURE = 12;
      if (mode === 'video_get') {
        const lectureUrl = String(body.lecture_url || '').trim().slice(0, 1500);
        if (!lectureUrl || !env.QUIZ_KV) return jsonResponse({ videos: [] });
        const rawList = await env.QUIZ_KV.get(PUBVID_PREFIX + (await sha256Hex(lectureUrl)));
        let list = []; try { list = rawList ? JSON.parse(rawList) : []; } catch (e) { list = []; }
        return jsonResponse({ videos: Array.isArray(list) ? list : [] });
      }

      const OWNER_ONLY_MODES = ['get_ai_log', 'get_banned', 'ban_user', 'unban_user', 'ai_status', 'video_env_check', 'video_start', 'video_poll', 'video_generate', 'course_level_summary', 'video_explain', 'keys_status', 'video_tts', 'video_voices', 'video_rewrite_scene', 'video_publish', 'video_unpublish', 'design_summary'];
      if (OWNER_ONLY_MODES.includes(mode)) {
        // FIX: these four used to run with no check at all. Now the Worker
        // verifies the caller's Firebase ID token itself and requires the
        // "owner" role, instead of trusting whatever the client sends.
        const account = await verifyOwner(request, env);
        if (!account || account.role !== 'owner') {
          return jsonResponse({ error: 'unauthorized' }, 403);
        }
      }

      if (mode === 'video_publish' || mode === 'video_unpublish') {
        const lectureUrl = String(body.lecture_url || '').trim().slice(0, 1500);
        const videoUrl = String(body.video_url || '').trim().slice(0, 1500);
        if (!lectureUrl || !env.QUIZ_KV) return jsonResponse({ error: 'bad request' }, 400);
        const listKey = PUBVID_PREFIX + (await sha256Hex(lectureUrl));
        let list = []; try { const r = await env.QUIZ_KV.get(listKey); list = r ? JSON.parse(r) : []; } catch (e) { list = []; }
        if (!Array.isArray(list)) list = [];
        if (mode === 'video_unpublish') {
          list = list.filter((v) => v && v.url !== videoUrl);
        } else {
          // only our own courses-worker R2 file urls may be published (no arbitrary links)
          if (videoUrl.indexOf(COURSES_WORKER_ORIGIN + '/?action=file&k=') !== 0) return jsonResponse({ error: 'invalid video url' }, 400);
          list = list.filter((v) => v && v.url !== videoUrl);
          list.unshift({
            url: videoUrl,
            title: String(body.title || 'شرح بالفيديو').slice(0, 150),
            explain_mode: ['theory', 'intensive', 'comprehensive'].includes(body.explain_mode) ? body.explain_mode : '',
            scenes: Math.max(0, Math.min(60, parseInt(body.scenes, 10) || 0)),
            at: Date.now(),
            ...(cleanSummary(body.summary) ? { summary: cleanSummary(body.summary) } : {}),
          });
          list = list.slice(0, MAX_PUBLISHED_PER_LECTURE);
        }
        await env.QUIZ_KV.put(listKey, JSON.stringify(list));
        return jsonResponse({ ok: true, videos: list });
      }

      // ---- owner-only: analyze a course's existing hosted video -> study notes, in 3 short steps so the app
      // can show real progress and no single request has to stay open for minutes:
      //   video_start    : read the video, hand it to Gemini (or return cached notes)
      //   video_poll     : is Gemini done processing the file?
      //   video_generate : Gemini watches it and writes the notes
      // lets the app verify the Service Binding BEFORE it starts analysing dozens of videos
      if (mode === 'video_env_check') {
        return jsonResponse({
          binding: !!(env.COURSES_WORKER && typeof env.COURSES_WORKER.fetch === 'function'),
          binding_type: typeof env.COURSES_WORKER,
          gemini_key: !!env.GEMINI_API_KEY, gemini_keys_count: geminiKeys(env).length,
          kv: !!env.QUIZ_KV,
        });
      }

      if (mode === 'video_start') {
        const lectureId = String(body.lecture_id || '').trim();
        const videoUrl = String(body.video_url || '').trim();
        const title = String(body.title || 'فيديو').slice(0, 150);
        if (!lectureId || !isAllowedVideoUrl(videoUrl)) return jsonResponse({ error: 'invalid video' }, 400);

        if (env.QUIZ_KV && body.force !== true) {
          const cached = await env.QUIZ_KV.get('vidnotes:' + (await sha256Hex(lectureId)));
          if (cached) return jsonResponse({ cached: true, notes: cached });
        }

        // A Worker can't fetch another Worker's *.workers.dev URL from the same
        // account over the public internet (Cloudflare answers 404 / error 1042),
        // so use a Service Binding named COURSES_WORKER when it is configured.
        let videoRes;
        try {
          videoRes = (env.COURSES_WORKER && typeof env.COURSES_WORKER.fetch === 'function')
            ? await env.COURSES_WORKER.fetch(videoUrl)
            : await fetch(videoUrl);
        } catch (e) {
          return jsonResponse({ error: 'تعذّر الوصول لـ Worker الكورسات: ' + (e && e.message ? e.message : e) }, 502);
        }
        if (!videoRes.ok) {
          let detail = '';
          try { detail = (await videoRes.text()).replace(/\s+/g, ' ').slice(0, 160); } catch (e) { /* ignore */ }
          const hint = (!(env.COURSES_WORKER && typeof env.COURSES_WORKER.fetch === 'function') && videoRes.status === 404)
            ? ' — لازم تضيف Service Binding (مش Variable) اسمه COURSES_WORKER لـ Worker الكورسات.'
            : '';
          return jsonResponse({ error: 'تعذّر قراءة الفيديو (' + videoRes.status + ')' + (detail ? ' [' + detail + ']' : '') + hint }, 502);
        }

        const up = await uploadVideoToGemini(env, videoRes, title, { wait: false });
        return jsonResponse({ cached: false, file_name: up.name, file_uri: up.uri, mime_type: up.mimeType, state: up.state });
      }

      if (mode === 'video_poll') {
        const fileName = String(body.file_name || '');
        if (!/^files\/[A-Za-z0-9_-]+$/.test(fileName)) return jsonResponse({ error: 'invalid file' }, 400);
        const st = await fetch(`${GEMINI_FILES_BASE}/v1beta/${fileName}`, { headers: { 'x-goog-api-key': env.GEMINI_API_KEY } });
        if (!st.ok) return jsonResponse({ error: 'تعذّر قراءة حالة الفيديو عند Gemini (' + st.status + ')' }, 502);
        const f = await st.json();
        return jsonResponse({ state: f.state || 'UNKNOWN' });
      }

      if (mode === 'video_generate') {
        const lectureId = String(body.lecture_id || '').trim();
        const fileName = String(body.file_name || '');
        const fileUri = String(body.file_uri || '');
        const mimeType = String(body.mime_type || 'video/mp4');
        const title = String(body.title || 'فيديو').slice(0, 150);
        if (!lectureId || !/^files\/[A-Za-z0-9_-]+$/.test(fileName) || fileUri.indexOf(GEMINI_FILES_BASE) !== 0) {
          return jsonResponse({ error: 'invalid file' }, 400);
        }
        try {
          const prompt =
            'شاهد الفيديو التعليمي ده كامل (الصوت والصورة وأي نص أو شرائح أو سبورة أو أرقام بتظهر على الشاشة) واكتب ملاحظات مذاكرة مفصّلة ودقيقة عنه. ' +
            'اكتب بنفس لغة الشرح في الفيديو (غالبًا عربي، وسيب المصطلحات الإنجليزية بالإنجليزي). ' +
            'لازم تغطي: كل الأفكار والمفاهيم الأساسية بالترتيب، التعريفات، القواعد والقوانين والمعادلات، الخطوات العملية، الأمثلة اللي اتحلت (بأرقامها)، ونصائح المدرّس أو تنبيهاته. ' +
            'ما تخترعش معلومة مش موجودة في الفيديو. اكتب نص عادي بدون markdown (من غير ** أو #)، وتقدر تستخدم أسطر مرقّمة. ' +
            'ابدأ بسطر: "الموضوع: ..." بعدين الملاحظات.\n\nعنوان الفيديو: ' + title;
          const notes = await callGeminiText(env, [
            { fileData: { mimeType, fileUri } },
            { text: prompt },
          ]);
          if (env.QUIZ_KV) await env.QUIZ_KV.put('vidnotes:' + (await sha256Hex(lectureId)), notes, { expirationTtl: CACHE_TTL_SECONDS });
          return jsonResponse({ notes });
        } finally {
          await deleteGeminiFile(env, fileName);
        }
      }

      // ---- owner-only: merge every course video's notes into ONE level-wide summary ----
      if (mode === 'course_level_summary') {
        const items = Array.isArray(body.notes) ? body.notes : [];
        const courseName = String(body.course_name || 'الكورس').slice(0, 100);
        const courseNumber = Number(body.course_number) || 1;
        const joined = items
          .map((it, i) => '### جزء ' + (i + 1) + '\n' + String(it && it.notes || '').trim())
          .filter((t) => t.length > 20)
          .join('\n\n')
          .slice(0, 400000);
        if (!joined) return jsonResponse({ error: 'notes are required' }, 400);

        const prompt =
          'ده مادة مفصّلة طالعة من كل فيديوهات مستوى كامل في كورس "' + courseName + '" (المستوى ' + courseNumber + '). ' +
          'اكتب ملخص شامل واحد للمستوى كله بحيث الطالب يذاكر منه بدل ما يرجع للفيديوهات. ' +
          'قواعد مهمة: ' +
          '(1) نظّم الملخص حسب الموضوعات والمفاهيم نفسها، مش فيديو فيديو، وما تذكرش "الفيديو الأول/التاني" ولا أرقام الأجزاء. ' +
          '(2) ادمج الأفكار المتكررة في مكان واحد ورتّب الأقسام ترتيب منطقي من الأساسيات للأصعب. ' +
          '(3) خلّي التعريفات والقواعد والقوانين والخطوات والأمثلة المهمة (بأرقامها) موجودة كاملة ودقيقة، ومتخترعش معلومات مش في المادة. ' +
          '(3.5) اكتب نص عادي بدون أي علامات markdown: ممنوع ** أو # أو - في أول السطر. ' +
          '(4) اختم بقسم "نقاط المراجعة السريعة" فيه أهم النقاط في قايمة قصيرة. ' +
          'اكتب بنفس لغة المادة. رد بـ JSON صالح فقط بدون markdown fences، بالشكل: ' +
          '{"title":"...","sections":[{"heading":"...","paragraphs":["..."],"bullets":["..."]}]}. ' +
          'استخدم من 6 لـ 14 قسم حسب حجم المادة، وكل قسم فيه paragraphs أو bullets أو الاتنين.\n\nالمادة:\n\n' + joined;

        // a whole level can produce a long document: raise the output cap so the
        // JSON isn't cut off mid-way, then strip any markdown that slipped in.
        const result = await callGemini(env, [{ text: prompt }], { maxOutputTokens: 60000 });
        const clean = (t) => String(t == null ? '' : t)
          .replace(/\*\*(.+?)\*\*/g, '$1').replace(/\*\*/g, '').replace(/^\s{0,3}#{1,6}\s+/gm, '').replace(/`+/g, '').trim();
        if (result && Array.isArray(result.sections)) {
          result.title = clean(result.title);
          result.sections = result.sections.map((sec) => ({
            heading: clean(sec.heading),
            paragraphs: (sec.paragraphs || []).map(clean).filter(Boolean),
            bullets: (sec.bullets || []).map(clean).filter(Boolean),
          }));
        }
        return jsonResponse(result);
      }

      if (mode === 'get_ai_log') {
        const raw = await env.QUIZ_KV.get('ai_log');
        return jsonResponse({ log: raw ? JSON.parse(raw) : [] });
      }

      if (mode === 'get_banned') {
        const raw = await env.QUIZ_KV.get('banned_users');
        return jsonResponse({ banned: raw ? JSON.parse(raw) : [] });
      }

      if (mode === 'ban_user') {
        const target = (body.target || '').trim();
        if (!target) return jsonResponse({ error: 'target required' }, 400);
        const raw = await env.QUIZ_KV.get('banned_users');
        const list = raw ? JSON.parse(raw) : [];
        if (list.indexOf(target) === -1) list.push(target);
        await env.QUIZ_KV.put('banned_users', JSON.stringify(list));
        return jsonResponse({ ok: true, banned: list });
      }

      if (mode === 'unban_user') {
        const target = (body.target || '').trim();
        const raw = await env.QUIZ_KV.get('banned_users');
        const list = (raw ? JSON.parse(raw) : []).filter((t) => t !== target);
        await env.QUIZ_KV.put('banned_users', JSON.stringify(list));
        return jsonResponse({ ok: true, banned: list });
      }

      // Any mode from here on can call Gemini or reflects AI usage - block banned
      // IPs before doing anything else.
      const bannedRaw = await env.QUIZ_KV.get('banned_users');
      const bannedList = bannedRaw ? JSON.parse(bannedRaw) : [];
      if (bannedList.indexOf(requestIp) !== -1) {
        return jsonResponse({ error: 'ممنوع استخدام الذكاء الاصطناعي من هذا الجهاز — تواصل مع إدارة المنصة لو ده غلط.' }, 403);
      }

      // ---- AI explainer video script ------------------------------
      // ---- owner-only: design a JustM-style study sheet from lecture text / photos ----
      if (mode === 'keys_status') {
        const snap = keysSnapshot(env);
        if (body.probe) {
          const all = geminiKeys(env);
          const url = `https://generativelanguage.googleapis.com/v1beta/models/${GEMINI_MODEL}:generateContent`;
          const probeOne = (async (k, i) => {
            let st = 0, tx = '';
            try {
              const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-goog-api-key': k }, body: JSON.stringify({ contents: [{ role: 'user', parts: [{ text: 'ok' }] }], generationConfig: { maxOutputTokens: 4 } }), signal: AbortSignal.timeout(20000) });
              st = r.status; if (!r.ok) { try { tx = await r.text(); } catch (_) {} }
            } catch (_) { st = 0; }
            const day = /PerDay|per day|daily/i.test(tx);
            const state = st === 200 ? 'ok' : (st === 429 ? (day ? 'day' : 'rate') : ((st === 401 || st === 403 || (st === 400 && /API key|API_KEY_INVALID/i.test(tx))) ? 'auth' : (st === 0 ? 'net' : 'err')));
            if (state === 'ok') { delete GEMINI_KEY_COOLDOWN[k]; delete GEMINI_KEY_WHY[k]; }
            else if (state === 'day') { GEMINI_KEY_COOLDOWN[k] = Date.now() + 20 * 60000; GEMINI_KEY_WHY[k] = 'day'; }
            else if (state === 'rate') { GEMINI_KEY_COOLDOWN[k] = Date.now() + 45000; GEMINI_KEY_WHY[k] = 'rate'; }
            let detail = '';
            if (state !== 'ok') { try { detail = (JSON.parse(tx).error || {}).message || ''; } catch (_) { detail = String(tx || '').slice(0, 140); } detail = String(detail).slice(0, 140); }
            return { n: i + 1, tail: k.slice(-4), state, status: st, detail, uses: GEMINI_KEY_USES[k] || 0 };
          });
          const res = [];
          for (let b = 0; b < all.length; b += 4) res.push(...(await Promise.all(all.slice(b, b + 4).map((k, j) => probeOne(k, b + j)))));
          return jsonResponse({ build: BUILD_VERSION, model: GEMINI_MODEL, fallback: (env && env.GEMINI_FALLBACK_MODEL) || GEMINI_FALLBACK_MODEL_DEFAULT, total: all.length, slots: 20, ready: res.filter((x) => x.state === 'ok').length, keys: res, probed: true, events: GEMINI_EVENTS.slice(-40) });
        }
        return jsonResponse({ build: BUILD_VERSION, model: GEMINI_MODEL, fallback: (env && env.GEMINI_FALLBACK_MODEL) || GEMINI_FALLBACK_MODEL_DEFAULT, ...snap, probed: false, events: GEMINI_EVENTS.slice(-40) });
      }
      if (mode === 'ai_status') {
        let cached = null;
        try { if (env.QUIZ_KV && !body.force) cached = JSON.parse((await env.QUIZ_KV.get('ai_health')) || 'null'); } catch (_) {}
        if (cached && Date.now() - cached.t < 45000) return jsonResponse({ build: BUILD_VERSION, state: cached.state, reason: cached.reason, checked_at: cached.t, cached: true });
        let status = 0, errText = '';
        try {
          // v6.11: probe through geminiFetch so the status card reflects ALL keys (it used to test only the first one and kept saying "Unavailable").
          const pr = await geminiFetch(env, `https://generativelanguage.googleapis.com/v1beta/models/${GEMINI_MODEL}:generateContent`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ contents: [{ role: 'user', parts: [{ text: 'ok' }] }], generationConfig: { maxOutputTokens: 4 } })
          }, true);
          status = pr.status;
          if (!pr.ok) { try { errText = await pr.text(); } catch (_) {} }
        } catch (_) { status = 0; }
        const c = classifyAiHealth(status, errText);
        try { if (env.QUIZ_KV) await env.QUIZ_KV.put('ai_health', JSON.stringify({ t: Date.now(), state: c.state, reason: c.reason, status }), { expirationTtl: 3600 }); } catch (_) {}
        return jsonResponse({ build: BUILD_VERSION, state: c.state, reason: c.reason, checked_at: Date.now(), cached: false });
      }
      if (mode === 'design_summary') {
        const text = String(body.text || '').trim().slice(0, 60000);
        const images = Array.isArray(body.images) ? body.images.slice(0, 12) : [];
        if (!text && !images.length) return jsonResponse({ error: 'اكتب نص المحاضرة أو ارفع صورها' }, 400);
        const titleHint = String(body.title || '').trim().slice(0, 200);
        const subHint = String(body.subtitle || '').trim().slice(0, 200);
        const brief = body.detail === 'brief';
        const dprompt =
          'أنت أستاذ جامعي عربي تُعدّ ملخص مذاكرة مصممًا على طريقة ملفات JustM المرتبة. حوّل مادة المحاضرة المرفقة (نص و/أو صور صفحات أو سبورة أو خط يد) إلى ملف دراسة منظم. ' +
          'اقرأ الصور بعناية واستخرج كل ما فيها حرفيًا بما في ذلك الأرقام والقوانين والجداول، وصحّح الأخطاء الإملائية الواضحة فقط. لا تخترع معلومة ولا رقمًا غير موجود في المادة، ولا تغيّر مصطلحات المحاضرة. ما لا يُقرأ بوضوح اكتبه كما يبدو أو اتركه. ' +
          (brief ? 'المستوى: مختصر ومركّز للمراجعة السريعة، لكن لا تُسقط تعريفًا أو قانونًا أو رقمًا مهمًا. ' : 'المستوى: كامل ومفصّل، يغطي كل نقاط المحاضرة بالترتيب دون إسقاط تعريف أو قانون أو مثال أو ملاحظة. ') +
          'قسّم الملف إلى أقسام بنفس ترتيب المحاضرة؛ لكل قسم label ترتيبي ("أولاً" ثم "ثانياً" ثم "ثالثاً" ...) وtitle هو اسم القسم، وداخله blocks بالأنواع التالية فقط: ' +
          'definition (تعريف أو مفهوم أساسي)، info (معلومة أو شرح مكمّل)، warning (تنبيه أو أخطاء شائعة أو عيوب أو استثناءات)، example (مثال أو تطبيق أو فائدة)، note (ملاحظة سريعة)، summary (خلاصة أو أهداف أو استخدامات)، table (جدول أو مقارنة)، formula (قانون أو معادلة)، paragraph (فقرة عادية بدون صندوق). ' +
          'لكل block: title عنوان قصير للصندوق (بدون رموز تعبيرية)، badge يكون "مهم" أو "مهم جداً" فقط للنقاط التي يُتوقع أن تأتي في الامتحان وإلا اتركه فارغًا، text شرح بجمل واضحة، items قائمة نقاط (ومعها numbered=true إذا كانت خطوات أو ترتيبًا، وإلا false). ' +
          'في أي نص أو نقطة: ضع الكلمة أو العبارة المهمة (مصطلح أو رقم أو قاعدة) بين [[ ]] للتظليل الأصفر، من 1 إلى 3 تظليلات في الصندوق الواحد وبحد أقصى كلمات قليلة لكل تظليل، واكتب عنوان النقطة داخل القائمة بين ** ** بالشكل **العنوان:** الشرح. ' +
          'للمقارنات بين شيئين أو أكثر استخدم table ببنية headers وrows (العمود الأول اسم العنصر المقارَن)، وللقوانين استخدم formula بنص المعادلة نفسه مع title اسم القانون، ولا تكرر محتوى الجدول في text. ' +
          'لا تستخدم markdown غير ** ** و[[ ]]، ولا HTML، ولا رموز تعبيرية. ابدأ بـ title عنوان المحاضرة، وsubtitle اسم المادة/الدكتور إن ذُكر في المادة، وlecture_line جملة قصيرة تعرّف المحاضرة (مثل: المحاضرة السابعة — النظرية الكينزية). ' +
          (titleHint ? ('عنوان المحاضرة المطلوب حرفيًا: ' + titleHint + '. ') : '') +
          (subHint ? ('سطر المادة المطلوب حرفيًا: ' + subHint + '. ') : '') +
          'أرجع JSON صالحًا فقط.' +
          (text ? ('\n\nنص المحاضرة:\n' + text) : '');
        const dparts = [{ text: dprompt }];
        for (const img of images) {
          if (img && img.mimeType && img.data) dparts.push({ inlineData: { mimeType: String(img.mimeType), data: String(img.data) } });
        }
        let draw;
        try {
          draw = await callGemini(env, dparts, { maxOutputTokens: 32000, responseMimeType: 'application/json', responseSchema: DESIGN_SUMMARY_SCHEMA, temperature: 0.2 });
        } catch (e1) {
          if (e1 && e1.status === 502) {
            draw = await callGemini(env, [{ text: dprompt + '\n\nإعادة محاولة: أخرج JSON كاملًا وصالحًا فقط واجعل الصياغة أكثر إيجازًا.' }].concat(dparts.slice(1)), { maxOutputTokens: 20000, responseMimeType: 'application/json', responseSchema: DESIGN_SUMMARY_SCHEMA, temperature: 0.1 });
          } else { throw e1; }
        }
        const keep = (v, n) => String(v == null ? '' : v).replace(/[#`<>]/g, '').trim().slice(0, n || 4000);
        draw = draw && typeof draw === 'object' ? draw : {};
        const TYPES = ['definition', 'info', 'warning', 'example', 'note', 'summary', 'table', 'formula', 'paragraph'];
        const dsections = (Array.isArray(draw.sections) ? draw.sections : []).slice(0, 25).map((sec) => ({
          label: keep(sec && sec.label, 20),
          title: keep(sec && sec.title, 200),
          blocks: (Array.isArray(sec && sec.blocks) ? sec.blocks : []).slice(0, 20).map((b) => {
            b = b && typeof b === 'object' ? b : {};
            let table = null;
            if (b.table && Array.isArray(b.table.rows) && b.table.rows.length) {
              table = {
                headers: (Array.isArray(b.table.headers) ? b.table.headers : []).slice(0, 6).map((c) => keep(c, 200)),
                rows: b.table.rows.slice(0, 30).map((r) => (Array.isArray(r) ? r.slice(0, 6).map((c) => keep(c, 400)) : [])).filter((r) => r.length)
              };
            }
            return {
              type: TYPES.includes(String(b.type)) ? String(b.type) : 'paragraph',
              title: keep(b.title, 200),
              badge: /جداً|جدا/.test(String(b.badge || '')) ? 'مهم جداً' : (/مهم/.test(String(b.badge || '')) ? 'مهم' : ''),
              text: keep(b.text, 3000),
              items: (Array.isArray(b.items) ? b.items : []).slice(0, 14).map((i) => keep(i, 900)).filter(Boolean),
              numbered: !!b.numbered,
              formula: keep(b.formula, 400),
              ...(table ? { table } : {})
            };
          }).filter((b) => b.title || b.text || b.items.length || b.formula || b.table)
        })).filter((sec) => sec.title && sec.blocks.length);
        if (!dsections.length) return jsonResponse({ error: 'DESIGN_EMPTY', message: 'ما قدرتش أطلّع أقسام من المادة، جرّب صور أوضح أو نص أكتر.' }, 502);
        return jsonResponse({ doc: { title: keep(draw.title || titleHint || 'ملخص المحاضرة', 200), subtitle: keep(draw.subtitle || subHint, 200), lecture_line: keep(draw.lecture_line, 300), sections: dsections } });
      }

      if (mode === 'video_explain') {
        // v6.24: Cloudflare cuts a request after ~100 s (HTTP 524). The optional teacher/trick/repair passes share what is left of a 150 s budget
        // and are skipped, never waited for, once it is gone: the script from the first call is always kept.
        const __t0 = Date.now();
        const __diag = { teacher: { jobs: 0, ok: 0, replaced: 0, failed: 0, skipped: 0, err: '' } };
        const __ev0 = GEMINI_EV_SEQ, __log = [];
        const L = (icon, msg) => { __log.push({ q: 0, t: Date.now(), i: icon, m: msg }); };
        L('🚀', 'بدأ الجزء ' + (parseInt(body.part_index, 10) || 1) + ' من ' + (parseInt(body.part_total, 10) || 1));
        const budgetLeft = () => 125000 - (Date.now() - __t0); // everything must finish well before the 200 s hard deadline
        const withBudget = (pr, ms) => Promise.race([pr.catch(() => null), new Promise((r) => setTimeout(() => r(null), Math.max(0, ms)))]);
        const text = String(body.text || '').trim().slice(0, 70000);
        const images = Array.isArray(body.images) ? body.images.slice(0, 12) : [];
        const subject = String(body.subject || 'المادة').slice(0, 120);
        const request = String(body.request || '').trim().slice(0, 3000);
        if (!text && !images.length) {
          return jsonResponse({ error: 'محتوى المحاضرة مطلوب' }, 400);
        }
        const effectiveRequest = request || 'اشرح المحاضرة كاملة من البداية للنهاية، مع الحفاظ على ترتيب الأفكار وعدم إسقاط النقاط الأساسية.';

        const explainMode = ['theory', 'intensive', 'comprehensive'].includes(body.explain_mode) ? body.explain_mode : '';
        const MODE_LENGTH = {
          theory: 'اجعل الفيديو النظري لهذا الجزء كله نحو دقيقة إلى دقيقتين إجمالًا (150 إلى 300 كلمة تقريبًا موزعة على مشهدين أو ثلاثة). اجعل كل مشهد 50 إلى 110 كلمات، واشرح الفكرة والتعريف والأهمية بوضوح من المصدر. اجمع النقاط المتقاربة، واحذف الحشو والتكرار، ولا تسقط الفكرة الأساسية.',
          intensive: 'سرد كل مشهد من 60 إلى 110 كلمة، أسلوب سريع ومباشر، والأولوية للقوانين والأرقام وخطوات الحل',
          comprehensive: 'شرح تفصيلي بدون أي تلخيص، زي NotebookLM، وحدد طول كل نقطة حسب صعوبتها بنفسك. (أ) نظري بسيط وكلام واضح: اشرحه زي ما هو في الملف مع توضيح بسيط لأي حاجة مش مفهومة، من 100 إلى 200 كلمة. (ب) عملي مباشر مبني على تعويض وجمع وطرح (زي قائمة الدخل): اذكر القانون بالكلام ثم عوّض بالأرقام الفعلية بندًا بندًا ثم الناتج، مثل: صافي إيراد المبيعات = المبيعات − الخصومات − المردودات = 3,600,000 − 24,000 − 76,000 = 3,500,000. من 150 إلى 300 كلمة (دقيقة إلى دقيقتين) من غير حشو ومن غير تلخيص. (ج) فكرة كبيرة فيها قوانين كتيرة وتحتاج تفكير: اشرحها بالتفصيل وحل الأمثلة خطوة خطوة، من 400 إلى 600 كلمة كحد أقصى (من 3 إلى 4 دقائق)، ولا تطوّل أكتر من كده. أهم حاجة الدقة: راجع كل عملية حسابية قبل ما تكتبها، واستخدم أرقام الملف نفسها، والكتابة على الشاشة تتنقل من الملف بأرقامه ومصطلحاته بدون تحريف.'
        };
        const modeRules = explainMode ? ('قواعد الطول الخاصة بالنمط المختار، وهي تلغي أي نطاق سابق لعدد المشاهد أو مدتها أو طول السرد: ' + MODE_LENGTH[explainMode] + '. ') : '';
        const partTotal = Math.max(1, Math.min(8, parseInt(body.part_total, 10) || 1));
        const sceneTarget = Math.max(1, Math.min(12, parseInt(body.scene_target, 10) || 3));
        const partRule = partTotal > 1 ? ('هذه الدفعة جزء من محاضرة أطول مقسمة على ' + partTotal + ' دفعات: اكتب حوالي ' + sceneTarget + ' مشهد/مشاهد لهذه الدفعة فقط (يلغي أي عدد مشاهد مذكور سابقًا)، وخلّي كل مشهد طويل وعميق حسب طول السرد المطلوب. ') : '';
        const calcRules = 'شرح الأرقام والقوائم المالية والمعادلات (مهم جدًا): كلما ظهر في المصدر جدول أو قائمة أو مسألة فيها أرقام يتم الحساب منها (مثل قائمة الدخل أو الميزانية أو أي معادلة بأرقام)، لا تقرأ الأرقام كأنها قائمة؛ استخدم visual_type="calc" وأضف calc_steps: مصفوفة من 2 إلى 4 خطوات، كل خطوة {label,formula,numbers,result}. label اسم البند المحسوب بالعربي (مثل: إجمالي الإيرادات). formula المعادلة بالكلمات بالعربي بأسماء البنود نفسها كما في المصدر (مثل: صافي المبيعات + إيراد التوزيعات + إيراد الإيجار). numbers نفس المعادلة بالأرقام فقط من المصدر (مثل: 3,500,000 + 100,000 + 70,000). result الناتج (مثل: 3,670,000). راجع كل عملية حسابية بنفسك: لا تخترع أرقامًا ولا تكتب ناتجًا خاطئًا، ولو لم تتأكد من البند فلا تذكره. في narration اشرح بصوت هادئ وبسيط كمدرّس: قل "إجمالي الإيرادات يساوي صافي المبيعات زائد إيراد التوزيعات زائد إيراد الإيجار، يعني ثلاثة ملايين وخمسمائة ألف زائد مائة ألف زائد سبعين ألف، يساوي ثلاثة ملايين وستمائة وسبعين ألف"، ثم انتقل للبند التالي بنفس الأسلوب، واجعل ترتيب الخطوات هو ترتيب ظهورها في السرد. اجعل صافي الدخل أو الناتج النهائي آخر خطوة. '
        const problemRules = 'المسائل العملية والأمثلة المحلولة (أهم قاعدة في الفيديو): أي مشهد فيه أرقام أو حساب أو قائمة مالية أو مثال محلول يجب أن يكون visual_type="problem" وأن يعمل كأستاذ حقيقي على السبورة: (1) يعيد بناء السؤال أولًا حتى لو كان المصدر يعرض الحل مباشرة بدون سؤال؛ استنتج المعطيات من الأرقام الموجودة في الحل أو الجدول، واكتبها في problem.statement بصياغة سؤال واضح (مثل: بلغت المبيعات 500,000 جنيه ومردودات المبيعات 20,000 جنيه... احسب صافي المبيعات)، ولا تضف أي رقم غير موجود في المصدر. (2) problem.tables: ضع المعطيات في جدول واضح بالتفصيل (عمود البيان وعمود المبلغ، ويمكن عمود ثالث للملاحظة) يتضمن كل رقم مستخدم في الحل بنفس اسم البند في المصدر؛ وإن كان في المصدر جدول أو قائمة فانسخها كاملة (حتى 3 جداول، 16 صفًا، 5 أعمدة). (3) problem.requirement: جملة المطلوب (ماذا نحسب بالضبط). (4) problem.answers: كل مطلوب أو خطوة حساب بالترتيب (حتى 8) بصيغة {label,formula,numbers,result}: label اسم البند، formula القانون بالكلمات بأسماء البنود نفسها، numbers نفس القانون بالأرقام المعوّضة من الجدول فقط، result الناتج مع الوحدة. حل الأرقام خطوة خطوة كأستاذ: لا تقفز للناتج، وإن كان الحل يحتاج مجموعًا أو فرقًا وسيطًا فاجعله خطوة مستقلة. راجع كل عملية حسابية مرتين وصحّح أي رقم لا يطابق المصدر. (5) problem.final: جملة النتيجة النهائية (مثل: صافي المبيعات = 470,000 جنيه). لا تستخدم worked_example ولا calc للأرقام، ولا تضع source_image_index في مشاهد problem. لو احتاج المثال أكثر من 8 خطوات قسّمه على مشهدين problem متتاليين. ';
        const structureRules = 'تقسيم الشرح على طريقة ملفات JustM الجاهزة (مهم جدًا): قسّم الفيديو على أقسام المحاضرة نفسها بنفس ترتيبها، ومشهد أو أكثر لكل قسم. لكل مشهد اكتب section_label بصيغة ترتيبية قصيرة: "أولاً" ثم "ثانياً" ثم "ثالثاً" ثم "رابعاً" ثم "خامساً"... (أو رقم لو القسم المرقّم في الملف) ويبقى نفس الترتيب في الفيديو كله، وخلّي title اسم القسم نفسه كما في الملف. لو في المحاضرة تعريف فاكتبه في مشهد card في أول bullet بدون تغيير. لما يكون فيه مقارنة بين شيئين (مثل المالية مقابل الإدارية، أو أنواع، أو مراحل) استخدم visual_type="table" برأس أعمدة واضح وأول عمود هو اسم العنصر المقارَن، أو "compare" واكتب كل نقطة بصيغة «اسم الطرف: الشرح» وبنفس ترتيب الطرفين. ';
        const highlightRules = 'تظليل الكلمات المهمة: في bullets وفي خلايا الجداول وفي visual_focus ضع الكلمة أو المصطلح المهم (اسم المفهوم، التعريف، الرقم المهم) بين علامتين مزدوجتين مثل [[أساس الاستحقاق]]، من كلمة إلى ثلاث كلمات فقط، وبحد أقصى 2 إلى 3 تظليلات في المشهد الواحد، ولا تظلل جملة كاملة. ممنوع تمامًا استخدام العلامات [[ ]] داخل narration أو داخل أي حقل رقمي (calc_steps أو problem.answers) ولا في العنوان. ';
        const beatRules = 'ربط الصوت بالشاشة (مهم جدًا حتى لا يسبق الكلام الكتابة): اكتب narration مقسّمًا إلى أجزاء مفصولة بالعلامة ¶ (علامة الفقرة) تمامًا، والجزء الواحد هو ما يقوله المدرّس وهو يشير إلى عنصر واحد على الشاشة، بحيث لا يتحدث عن عنصر قبل جزئه. في مشاهد problem: جزء أول يقرأ السؤال ويصف الجدول وأرقامه، ثم جزء للمطلوب، ثم جزء لكل خطوة في answers بنفس ترتيبها (القانون بالكلام ثم الأرقام ثم الناتج)، ثم جزء أخير للنتيجة النهائية؛ فعدد الأجزاء = عدد اللوحات (سؤال + مطلوب + عدد answers + نتيجة نهائية). في مشاهد cards وsteps وcompare وflow وtimeline: جزء مقدمة قصير ثم جزء لكل نقطة من bullets بنفس الترتيب. في calc: جزء لكل خطوة. في المشاهد البسيطة (card وfocus وsource_image) يمكن جزء واحد أو اثنان. لا تكتب علامة ¶ في أي مكان آخر ولا تبدأ بها ولا تكررها. ';
        const boardRules = 'أسلوب سبورة المدرس بطريقة ملفات JustM (هذه القاعدة هي الأقوى وتلغي أي قاعدة سابقة تخص أنواع العرض مثل problem وcalc وworked_example): استخدم visual_type="board" في كل مشهد شرح، وأضف الحقل board: مصفوفة من 4 إلى 12 لوحة (blocks) بترتيب تدريس المدرس (لوحة منفصلة لكل فكرة، ولا تدمج «بالبلدي» مع التعريف الأكاديمي أبدًا: لوحة info عنوانها «فكرة … بالبلدي» ولوحة definition مستقلة بشارة «مهم» للتعريف الأكاديمي)، وهذا هو ما يُكتب على الشاشة سطرًا سطرًا بينما يشرح المدرس شفهيًا. اكتب المعلومة نفسها على الشاشة وليس عنوانها فقط: التعريف يُكتب في text بصيغة مختصرة وواضحة (حتى 40 كلمة) مع الكلمة المهمة بين [[ ]]، وكل نقطة في items تُكتب label (عنوان قصير 2 إلى 8 كلمات) وtext (شرح من سطر أو سطرين) وليس عنوانًا وحده. أما الشرح الموسّع والأسباب والأمثلة والتشبيهات فتقال شفهيًا في حقول say. أنواع type المسموحة: definition (تعريف، برتقالي)، info (معلومة، أزرق)، warning (تنبيه/عيوب/أخطاء شائعة، أحمر)، example (مثال/فوائد/نتائج، أخضر)، note (ملاحظة، أصفر)، summary (أهداف/استخدامات/خلاصة، بنفسجي)، question (نص مسألة)، steps (خطوات الحل)، formula (قانون)، table (جدول مقارنة أو بيانات)، fill (جدول ناقص يُكمَّل خطوة خطوة). لكل لوحة: title عنوان قصير يتضمن العدد إن وُجد (مثل: استخدامات جداول الحياة (3 استخدامات))، وbadge اختياري ("مهم" أو "مهم جداً" أو "مهم للامتحان") لما يتوقع أن يأتي في الامتحان، وsay: ما يقوله المدرس عند ظهور اللوحة (من 25 إلى 70 كلمة)، وitems لأنواع الصناديق، وsay داخل كل item: ما يقوله عن النقطة (من 20 إلى 60 كلمة) ويزيد على المكتوب ولا يكرره حرفيًا. للجدول: table {headers,rows} (حتى 10 صفوف و5 أعمدة، والعمود الأول اسم العنصر، وضع [[ ]] على 1-2 خلية مهمة) وحقل say2 يشرح الجدول صفًا صفًا (من 40 إلى 120 كلمة). للقانون: formula نص القانون بالرموز أو الكلمات، وtitle اسم القانون (مثل: دالة كينز) ثم لوحة table تشرح كل رمز (الرمز | المسمى | العلاقة). لا تكتب narration في مشاهد board (يُبنى تلقائيًا من say)، واترك bullets فارغة. المسائل الحسابية تُبنى بهذا الترتيب كما في ملفات JustM: (1) question: نص المسألة بالمعطيات والمطلوب، (2) table: جدول المعطيات، (3) formula: القانون المستخدم، (4) steps: خطوات الحل، كل خطوة item فيها label اسم ما نحسبه وeq المعادلة بالأرقام فقط (أرقام ورموز + − × ÷ = ولا حروف عربية، مثل: 2,000 = 1,000 + 1,000) وsay تشرح، (5) table: جدول النتيجة والقرار النهائي. وإن كان المصدر يعرض الحل فقط دون سؤال فأعد بناء السؤال والمعطيات من أرقام الحل نفسها كأنك المدرس دون إضافة أي رقم غير موجود في المصدر. راجع كل حساب مرتين وصحّح أي رقم لا يطابق المصدر. للجداول التي يطلب المصدر إكمالها أو التي تُحسب خانة خانة (مثل جدول الحياة) استخدم fill: headers، وrows_before هو الجدول كما أُعطي والخانات المجهولة فيه "....", وrows_final هو الجدول بعد الإكمال كاملًا، وsteps: لكل عمود مجهول عنصر {col (رقم العمود يبدأ من 0), label اسم العمود, formula قانونه, cells: مصفوفة معادلات رقمية لكل صف من الصفوف بنفس ترتيبها (مثل: 76291 = 76718 − 427، واترك الخانة المعطاة أصلًا فارغة)}، وsay تقدّم الجدول وsay2 تشرح ترتيب الإكمال والقانون. لا تتجاوز 12 صفًا. ممنوع اختراع أرقام أو إخراج معادلة غير صحيحة حسابيًا. نوّع اللوحات داخل المشهد ولا تكتب أكثر من 130 كلمة مكتوبة على الشاشة في المشهد الواحد؛ ولا تقل في say شيئًا غير موجود في معنى المصدر. يجوز مشهد خريطة مفاهيم واحد (flow) في بداية كل قسم بعقد قصيرة ثم تتبعه مشاهد board تكتب مضمون كل عقدة. ';
        const styleRules = structureRules + highlightRules + calcRules + problemRules + beatRules + boardRules + 'قواعد الشكل: (1) لما المشهد بيشرح مكونات أو أجزاء أو أنواع أو خطوات متتابعة (من 3 إلى 4 عناصر) استخدم visual_type="cards" واكتب كل عنصر في bullets بصيغة «العنوان: شرح قصير جملة أو جملتين»، بدل ما تحط كل حاجة في concept_map. (2) لما فيه مقارنة بين شيئين استخدم "compare" أو "table" بدل النص. (3) في المسائل والأمثلة العملية استخدم "worked_example" واكتب كل خطوة في solution مع step وwhy وcalculation، وفي calculation اكتب العملية الحسابية بالأرقام الفعلية خطوة خطوة (مثال: 500 + 300 + 200 = 1,000) وقول في السرد المجموع جه إزاي ومن أنهي أرقام، ولا تقفز للناتج النهائي من غير ما توضح الحساب. (3.1) في الحسابات المباشرة اكتب في bullets أو solution كل بند ورقمه، وفي السرد قل القانون بالكلام ثم الأرقام ثم الناتج، وراجع المجاميع والفروق مرتين قبل ما تكتبها. (4) نوّع بين أنواع العرض ولا تستخدم نفس النوع في أكتر من مشهدين ورا بعض. ';
        const LEN_BY_MODE = {
          theory: 'نظري مبسّط: اشرح كل فكرة بوضوح لكن لا تختصر المكتوب على السبورة. كل مشهد يغطي من صفحتين إلى ثلاث من المصدر، فالسرد الكلي (مجموع كل say) لكل مشهد من 450 إلى 750 كلمة.',
          intensive: 'مكثّف: أولوية للقوانين والأرقام والمسائل وخطوات الحل، مع نظري مركّز لا يُسقط التعريفات. كل مشهد يغطي من صفحتين إلى ثلاث، والسرد الكلي لكل مشهد من 400 إلى 650 كلمة.',
          comprehensive: 'شامل: تفصيل كامل بلا تلخيص مثل مدرّس يشرح حصة كاملة. كل مشهد يغطي من صفحتين إلى ثلاث من المصدر، والسرد الكلي لكل مشهد من 600 إلى 1000 كلمة، والمسائل والجداول بالتفصيل خطوة خطوة.'
        };
        const lenRule = LEN_BY_MODE[explainMode] || LEN_BY_MODE.comprehensive;
        const focusMode = ['theory', 'practical'].includes(body.focus) ? body.focus : 'all';
        const focusRule = focusMode === 'theory'
          ? 'نطاق هذا الفيديو: النظري فقط. اكتب كل التعريفات والمفاهيم والقوائم والنظريات والمقارنات والعيوب والمميزات بالتفصيل بلا إسقاط أي معلومة، واستخدم لوحات definition وinfo وwarning وsummary وflow وtable للمقارنة. لا تحلّ مسائل رقمية ولا جداول حسابية (تُشرح في فيديو منفصل للعملي). '
          : focusMode === 'practical'
          ? 'نطاق هذا الفيديو: العملي فقط. اشرح كل مسألة ومثال محلول وقانون وجدول حسابي موجود في المصدر خطوة بخطوة بترتيب (question ثم table ثم formula ثم steps ثم جدول النتيجة)، وجداول fill للمطلوب إكماله. لا تشرح النظري المجرد إلا بجملة تمهيد قصيرة لكل مسألة. '
          : '';
        const hasTarget = Number.isFinite(parseInt(body.scene_target, 10));
        // v6.5: the scene count is a CEILING driven by topics, not a quota driven by page count. Related material
        // (e.g. bank types + what each does + why they matter) is told to live in ONE scene so the finished video
        // does not feel chopped into small clips.
        const countRule = hasTarget && partTotal === 1
          ? ('قسّم الشرح بحيث يغطي كل مشهد من صفحتين إلى ثلاث من المصدر بالترتيب (نحو ' + Math.max(2, sceneTarget) + ' مشاهد)، ولا تكتب مشهدًا قصيرًا لموضوع صغير؛ ضمّه لما قبله أو بعده في نفس الصفحات.')
          : partTotal > 1
          ? ('هذه الدفعة جزء من محاضرة أطول مقسمة على ' + partTotal + ' دفعات: اكتب لهذه الدفعة فقط، ومشهد واحد غنيّ يغطي كل ما فيها (وهي نحو صفحتين إلى ثلاث)، ولا تتجاوز مشهدين إلا لو احتوت أكثر من ثلاث صفحات.')
          : 'اجعل كل مشهد يغطي من صفحتين إلى ثلاث من المصدر، ولا تقطّع الموضوع الواحد.';
        // v6.6: theory used to be dumped as one long paragraph on the board with a single 30-80 word spoken beat, so the
        // narrator skimmed it. Long theory is now split into several boards / items, each with its own spoken beat.
        const theoryRule = 'قاعدة الشرح النظري (مهمة جدًا، وهي أقوى من «التعريف يُكتب كاملًا في text» إن كان التعريف طويلًا): ممنوع «جدار النص». نص أي لوحة (text) لا يزيد عن 55 كلمة. ' +
          'لو المصدر فيه فقرة طويلة أو عدة أفكار (مثل: «بالبلدي» + التعريف الأكاديمي + عيوب + قانون) فاكسرها إلى لوحات منفصلة بالترتيب: لوحة definition للتعريف الأكاديمي وحده، ولوحة warning أو info فيها items لكل نقطة (كل عيب أو ميزة أو شرط في item مستقل له label وtext وsay)، ولوحة formula للقانون ثم شرح رموزه. ' +
          'فقرة «بالبلدي» تُكتب في سطر قصير (حتى 25 كلمة) وتُحكى كاملة في say. ' +
          'وصوتك في say: لو اللوحة فيها text فاشرح كل جملة فيه ولا تلخّصها في سطر، وبما لا يقل عن نصف عدد كلمات الـ text، وأضف السبب أو مثالًا أو تشبيهًا. ' +
          'ولا تكتب لوحتين بنفس العنوان أو نفس النص. ';
        // v6.7: the narrator used to announce a list ("the stages are six...") or list items out loud while the board showed only a
        // one-line summary, and to say the items long before they were written. Everything said must be on the board at that moment.
        const listRule = 'قاعدة المكتوب والمنطوق (مهمة جدًا): أي تعداد في المصدر (مراحل، خطوات، أنواع، عيوب، شروط، وظائف...) يُكتب على السبورة كاملًا: كـ items لكل عنصر منها label وtext وsay، أو كلوحة flow لو مراحل متسلسلة من 3 إلى 6 (مثل مراحل تطور النقود: كل مرحلة عقدة). ' +
          'ممنوع لوحة تكتب جملة عامة مثل «مراحل تطور النقود» ثم تُحكى المراحل شفويًا دون كتابتها، وممنوع أن تذكر في say أسماء البنود أو تفاصيلها قبل أن تظهر على السبورة. ' +
          'say اللوحة التي فيها items أو صفوف جدول مقدمة قصيرة (15 إلى 35 كلمة) تقول عن ماذا اللوحة فقط دون تعداد محتواها، وكل بند أو صف يُحكى في say الخاص به لحظة ظهوره. ' +
          'وكل say لبند أو صف يبدأ بذكر اسمه نصًا قبل شرحه (اسم النظام أو الخطوة أو الصف نفسه)، ولا تقل «النظام ده» أو «الخطوة دي» من غير ما تسمّيه، لأن الطالب يسمع الصوت ويشوف الاسم على الشاشة ويحتاج يربط بينهم. وكل ما تقوله يكون مكتوبًا أمامك على السبورة في نفس اللحظة. ' +
          'قاعدة اللهجة (مهمة جدًا): كل حقول say وrow_say تُكتب بالعامية المصرية كأنك مدرس بيشرح لطلبته في قاعة، مثل: «يعني إيه كده؟» و«تعالوا نشوف» و«خد بالك» و«ببساطة». ممنوع قراءة الجملة المكتوبة على السبورة بنصها أو بفصحاها؛ اشرحها بكلامك مع مثال من الحياة اليومية (سعر، بيع، شراء، مرتب، سوق) ثم اربطها بالمصطلح. حافظ على المصطلح العلمي بالفصحى كما هو (مثل: وسيط للتبادل، وحدة قياس للأثمان، مخزن للقيمة، معيار للمدفوعات الآجلة) ولا تغيّر معناه أو تبدّله بمصطلح قريب منه (الأثمان ≠ الائتمان). ولا تكتب أي تعليمات عن الأداء أو اللهجة داخل say. ' +
          'قاعدة التبسيط (أهم قاعدة في الصوت): الطالب يسمعك عشان يفهم، مش عشان يسمع الكتاب. لكل مصطلح أو جملة مكتوبة قل معناها بكلام الشارع البسيط بعد ما تذكر اسمها، مثل: «التكاليف الثابتة يعني المصاريف اللي بتدفعها اشتغلت ولا ما اشتغلتش، زي إيجار المحل»، ثم مثال مصري، ثم اربطه بالمصطلح. ممنوع نهائيًا قراءة جملة الكتاب كما هي ولو بتغيير كلمة أو ترتيب. ' +
          'الأرقام والقوانين: قل القانون بكلامك (سعر البيع ناقص التكلفة المتغيرة) ثم الأرقام منطوقة (خمسين ناقص تلاتين، يعني عشرين جنيه) ثم معنى الناتج بالبلدي؛ ولا تنطق رموز الرياضيات، ولا تقل عناوين موجودة في الملف مثل «القانون والتعويض الحسابي» أو «الفهم والتفسير بالبلدي» لأنها عناوين وليست كلامًا. ' +
          'اكتب العناوين بإملاء صحيح من المصدر (تحليل التكلفة وليس التلفة). ' +
          'قاعدة الدقة (مهمة): كل كلمة تكتبها على السبورة (عناوين، تعريفات، خلايا جداول) تُنسخ من المصدر بحروفها وهمزاتها كما هي، وراجع كل مصطلح اقتصادي أو علمي حرفًا بحرف قبل ما تكتبه (مثل العائد، الائتمان، الأثمان، الندرة النسبية)، وممنوع أي حرف زائد أو ناقص أو مقلوب. ' +
          'وفي حقول say فقط (مش على السبورة) شكّل بالحركات المصطلحات اللي ممكن تتنطق غلط، مثل: النُّدرة النِّسبيّة، العَائد، السُّيولة. ولا تكتب أي كلمة إنجليزية داخل say؛ اكتب المصطلح الإنجليزي بنطقه العربي أو اذكر معناه العربي بس. ' +
          'الإضافات التعليمية (مهمة، وتُحسب خارج حد الـ130 كلمة المكتوبة): (1) مثال مصري: في say الخاص بكل تعريف أو بند رئيسي أضف جملة أو جملتين بمثال من الحياة اليومية في مصر (جنيه، سعر، مرتب، بنك، سوق، مصاريف البيت) يوضح الفكرة، دون أرقام غير موجودة في المصدر. ' +
          '(2) حيلة حفظ: بعد كل قائمة من 3 عناصر أو أكثر (مكونات، أهداف، خصائص، أنواع، خطوات) أضف مباشرة بعد لوحة القائمة نفسها (وقبل أي لوحة تليها، وليس في آخر المشهد) لوحة type=\"note\" عنوانها «حيلة للحفظ» وtext سطر واحد (حتى 20 كلمة) جملة أو اختصار مبني على كلمات عناصر القائمة بالترتيب يسهّل حفظها، وsay يقول نفس كلمات الحيلة المكتوبة حرفيًا ثم يشرحها (حتى 30 كلمة)، ولا تغيّر أي كلمة بين المكتوب والمنطوق؛ ويجوز أكثر من حيلة في المشهد (واحدة لكل قائمة). ' +
          '(3) غلطة شائعة: في آخر كل مشهد مهم أضف لوحة type=\"warning\" عنوانها «غلطة شائعة في الامتحان» وbadge «مهم للامتحان» وtext سطر أو سطرين (حتى 25 كلمة) عن خلط شائع بين مفهومين أو شرط ينساه الطالب، مبنية على ما في المصدر فقط. ' +
          '(4) سؤال سريع: في آخر المشهد أضف لوحة type=\"question\" عنوانها «سؤال سريع» وtext سؤال واحد قصير من المصدر، ومعها items فيها عنصر واحد label «الإجابة» وtext الإجابة المختصرة من المصدر، وsay اللوحة تقول «فكّر ثانية.. وتعالى نشوف الإجابة» وsay العنصر يقول الإجابة ويشرحها. ' +
          'لوحات (2) و(3) و(4) زيادة على الحد الأقصى للوحات المشهد ولا تُحسب منه. ' +
          'تجاهل (2) و(3) و(4) لو المشهد مقدمة أو مراجعة قصيرة أو ما فيه محتوى يستحق. ';
        const groupRule = 'قاعدة الترتيب (أهم من أي قاعدة دمج): المشاهد تمشي بنفس ترتيب المصدر بالضبط من أول الملف لآخره؛ ممنوع تقديم أو تأخير أي قسم، ولا تنتقل لمحاضرة أو قسم جديد قبل ما تنهي كل ما في السابق له. الدمج للأقسام المتجاورة في المصدر فقط، وممنوع تجميع أقسام متباعدة في مشهد واحد أو سحب محتوى من مكان بعيد (كمراجعة ختامية في آخر الملف) لإضافته لموضوع سابق؛ المراجعة الختامية إن وُجدت تُشرح في مشاهدها الخاصة في آخر الفيديو. ' +
          'قاعدة الدمج (مهمة جدًا): اجمع كل ما يخص موضوعًا واحدًا في مشهد واحد حتى لو جاء في صفحات أو أقسام متتالية — مثل أنواع البنوك مع وظيفة كل نوع وأهميتها، أو النظرية مع مقارنتها ونقاط الامتحان — ولا تقسّم الموضوع الواحد على مشهدين إلا إذا زاد عن 8 لوحات. ' +
          'المشهد الواحد حكاية متصلة: اربط بين لوحاته بجمل شفوية قصيرة داخل say مثل «وبعد كده نشوف…» و«طيب إيه الفرق بينهم؟» و«وده بيوصلنا لـ…». ' +
          'لا تكتب جملة افتتاح ولا ختام للمشهد نفسه، ولا تنطق «أولاً/ثانياً» ولا اسم المشهد في say، لأن الافتتاح والربط بين المشاهد يُضافان تلقائيًا. ' +
          'إن جمع المشهد أكثر من 4 لوحات فيجوز أن يتجاوز السرد الحد الأعلى للكلمات بما يلزم لشرح كل لوحة كاملة. ';
        const prompt =
          'أنت أستاذ جامعي عربي مصري الأسلوب تسجّل حصة بالفيديو على سبورة بنفس تصميم ملفات JustM المرتبة: عناوين، صناديق تعريف ملوّنة، نقاط مرقّمة بشرح، جداول، قوانين، وخطوات حل. ' +
          'القاعدة الذهبية: لو الطالب شغّل الفيديو بدون صوت لازم يفهم المحاضرة كلها من المكتوب على السبورة. فاكتب على السبورة المعلومة نفسها كاملة (التعريف بنصه، كل نقطة بعنوان وشرح، الأرقام، القوانين، الجداول)، لا عنوانها أو كلمة واحدة عنها. أما صوتك (حقول say) فيشرح ويضيف الأسباب والتشبيهات والأمثلة فوق المكتوب ولا يكرره حرفيًا. ' +
          'ممنوع التلخيص: لا تُسقط تعريفًا ولا نقطة ولا قانونًا ولا رقمًا ولا خطوة من المصدر، ولا تخترع معلومة أو رقمًا ليس في المصدر، وحافظ على مصطلحات الملف وترتيبه. إن كان شيء غير واضح في المصدر فقل ذلك بدل التخمين. ' +
          'شكل الإخراج: JSON فيه title (عنوان الشرح) وscenes. كل مشهد = قسم أو فكرة من المحاضرة، وفيه section_label ("أولاً" ثم "ثانياً" ثم "ثالثاً"...) وtitle (اسم القسم كما في الملف) وboard: من 5 إلى 10 لوحات بترتيب تدريس المدرّس، تُكتب على الشاشة لوحة لوحة بينما يشرح. ' +
          countRule + ' ' + groupRule + theoryRule + listRule + lenRule + ' ' + focusRule +
          'أنواع اللوحات (type): definition (تعريف)، info (معلومة)، warning (تنبيه أو عيوب أو أخطاء شائعة)، example (مثال أو فوائد أو نتائج)، note (ملاحظة)، summary (أهداف أو استخدامات أو خلاصة)، question (نص مسألة)، steps (خطوات حل)، flow (مخطط خطوات أو مراحل بأسهم من 3 إلى 6 عقد)، formula (قانون)، table (جدول)، fill (جدول ناقص يُكمَّل خلية خلية). نوّع اللوحات ولا تكرر نفس النوع في كل المشهد. ' +
          'كل لوحة: title عنوان قصير يتضمن العدد إن وُجد (مثل: استخدامات جداول الحياة (3 استخدامات))، وicon رمز تعبيري واحد مناسب، وbadge اختياري ("مهم" أو "مهم جداً" أو "مهم للامتحان") لما يتوقع أن يأتي في الامتحان، وsay (إجباري) ما يقوله المدرّس عند ظهور اللوحة من 30 إلى 80 كلمة. ' +
          'لأنواع الصناديق (definition وinfo وwarning وexample وnote وsummary وquestion وsteps وflow): التعريف يُكتب كاملًا في text مع الكلمة المهمة بين [[ ]]، ومعه items لو فيه نقاط. كل item فيه icon (رمز تعبيري)، وlabel (عنوان النقطة من 2 إلى 8 كلمات)، وtext (شرح من سطر أو سطرين من المصدر — إجباري ولا يُترك فارغًا إلا في steps وflow)، وsay (إجباري: ما يقوله المدرّس عن النقطة من 25 إلى 70 كلمة، يزيد على المكتوب ولا يكرره). حتى 7 نقاط في اللوحة. ' +
          'الجداول: table {headers,rows} حتى 10 صفوف و6 أعمدة (العمود الأول اسم العنصر، ضع [[ ]] على خلية أو اثنتين مهمتين). ولو في المصدر عنوان متداخل (مثل «السهم (أ)» فوق عمودين فرعيين) فلا تحذف عمودًا: اكتب اسم المجموعة في عنوان كل عمود فرعي مثل «(أ) العائد» و«(أ) العائد المتوقع». وفي أي خلية لا تكتب أكثر من نحو 25 كلمة لأن الخط صغير على الموبايل: اكتب الكلمات المفتاحية في الخلية واحكِ التفصيل في row_say، أو حوّل الصف الطويل إلى لوحة items. ولوحة الجدول نفسها يكون say فيها مقدمة قصيرة (15 إلى 35 كلمة) تقول عن ماذا الجدول وكم صفًا فيه. ثم حقل row_say (إجباري): مصفوفة نصوص بنفس عدد الصفوف وبنفس الترتيب بالضبط، وكل عنصر هو ما يقوله المدرّس عن هذا الصف وحده (من 20 إلى 45 كلمة): يبدأ باسم العنصر في العمود الأول ثم يشرح كل خلية في الصف بالترتيب بكلام طبيعي، فلا يقفز فوق أي خلية ولا يكتفي بذكر الأسماء ولا يكرر الصف السابق، ولا يكتب جملًا عامة مثل «نراجع الجدول بالتفصيل». لا تكتب say2 للجداول العادية، وشرح صفوف الجداول لا يُحسب ضمن حد كلمات المشهد. القانون: formula بنص القانون ومعه title باسمه، ثم لوحة table تشرح كل رمز. ' +
          'جدول يطلب المصدر إكماله أو يُحسب خانة خانة (مثل جدول الحياة): استخدم type="fill" مع fill: headers، وrows_before الجدول كما أُعطي والمجهول فيه "....", وrows_final الجدول بعد الإكمال كاملًا (حتى 12 صفًا)، وsteps لكل عمود مجهول {col رقم العمود من 0, label, formula, cells: معادلات رقمية لكل صف بنفس الترتيب مثل 76291 = 76718 − 427، وتُترك الخانة المعطاة أصلًا فارغة}، وsay يقدّم الجدول وsay2 يشرح ترتيب الإكمال. ' +
          'المسائل الحسابية بترتيب ملفات JustM: (1) question نص المسألة بالمعطيات والمطلوب، (2) table جدول المعطيات، (3) formula القانون، (4) steps خطوات الحل: كل item فيه label اسم ما نحسبه، وeq المعادلة بالأرقام فقط (أرقام ورموز + − × ÷ = بدون حروف عربية، مثل 2,000 = 1,000 + 1,000)، وsay تشرح بتفصيل، (5) table جدول النتيجة والقرار النهائي. لو المصدر يعرض الحل فقط فأعد بناء السؤال والمعطيات من أرقام الحل كأنك المدرّس دون أي رقم غير موجود في المصدر. راجع كل عملية حسابية مرتين وصحّح أي رقم لا يطابق المصدر. ' +
          'قاعدة الأرقام الناتجة (مهمة جدًا في المسائل وجداول الحل والتحقق وقوائم الدخل): أي رقم يكون ناتج عملية (مجموع أو فرق أو ضرب كمية في سعر أو نسبة...) لا يُقرأ كرقم مجرد. '
          + 'اشرح في say أو row_say كيف طلع: قل العملية والأرقام التي دخلت فيها بأسمائها ثم الناتج، مثال: «التكاليف المتغيرة في الوضع القديم: بنضرب الوحدات اللي اتباعت، خمسة وعشرين ألف وحدة، في تكلفة الوحدة الواحدة خمسة جنيه، فيطلع مية وخمسة وعشرين ألف جنيه». '
          + 'وفي جدول التحقق أو قائمة الدخل اشرح صفًا صفًا من أين جاء كل رقم (من المعطيات أو من الصف السابق)، وعند المقارنة بين وضعين (قديم وجديد) قل ما الذي تغيّر ولماذا، ولا تكتفِ بذكر الأرقام. ' +
          'يجوز في بداية قسم كبير مشهد قصير فيه لوحة flow تعرض المراحل بأسهم، وبعده مشاهد تكتب مضمون كل مرحلة. ' +
          'التظليل [[ ]] يُستعمل في text وفي label وtext لكل item وفي خلايا الجداول، من 1 إلى 3 مرات في اللوحة وحرف واحد على الأقل في كل item (اسم المصطلح الأهم)، ولا يوضع في say ولا في eq ولا في العناوين. لا تستخدم markdown ولا HTML. ' +
          'إن كانت الصفحة المصدر مرفقة كصورة وفيها جدول أو مسألة فضع source_image_index (رقم الصورة من 0) في المشهد. ' +
          'الموضوع: ' + subject + '\n' +
          'طلب الطالب: ' + effectiveRequest + '\n\n' +
          'مادة المحاضرة كما استُخرجت من الملف:\n' + text;

        const parts = [{ text: prompt }];
        for (const img of images) {
          if (img && img.mimeType && img.data) {
            parts.push({ inlineData: { mimeType: String(img.mimeType), data: String(img.data) } });
          }
        }

        let result;
        L('🧠', 'بيكتب السيناريو (' + String(text || '').length + ' حرف' + (images.length ? ' + ' + images.length + ' صورة' : '') + ') بموديل ' + GEMINI_MODEL);
        try {
          result = await callGemini(env, parts, {
            maxOutputTokens: 48000,
            responseMimeType: 'application/json',
            responseSchema: BOARD_SCRIPT_SCHEMA,
            temperature: 0.2,
            // v6.34: the long "thinking" phase of 2.5 models was most of the 3+ minutes; a small budget keeps the script quality and cuts the wait
            ...(/gemini-2\.5/i.test(String(GEMINI_MODEL)) ? { thinkingConfig: { thinkingBudget: 1024 } } : {})
          });
        } catch (firstErr) {
          // A second, compact retry prevents a transient/truncated JSON response
          // from turning into a useless 502. The retry explicitly asks for fewer,
          // denser scenes while preserving all source facts.
          if (firstErr && firstErr.status === 502) {
            const retryParts = [{ text: prompt + '\n\nإعادة محاولة تقنية: أخرج JSON صالحًا بالكامل. لا تكتب أي نص خارج JSON. التزم بصيغة board لكل مشهد (3 إلى 4 لوحات كحد أقصى في هذه المحاولة) واكتب say لكل لوحة ولكل نقطة بإيجاز، ولا تحذف التعريفات أو القوائم أو القوانين أو خطوات الحل. إذا لم توجد أمثلة أو جداول في المصدر فلا تضفها.' }];
            for (const img of images) {
              if (img && img.mimeType && img.data) retryParts.push({ inlineData: { mimeType: String(img.mimeType), data: String(img.data) } });
            }
            result = await callGemini(env, retryParts, {
              maxOutputTokens: 24000,
              responseMimeType: 'application/json',
              responseSchema: BOARD_SCRIPT_SCHEMA,
              temperature: 0.1
            });
          } else {
            throw firstErr;
          }
        }
        const clean = (v) => fixTypos(String(v == null ? '' : v)).replace(/[*#`]/g, '').trim();
        result = result && typeof result === 'object' ? result : {};
        result.title = clean(result.title || 'شرح بالفيديو');
        result.language = 'ar';
        const rawBrain = (result.brain && typeof result.brain === 'object') ? result.brain : {};
        result.brain = {
          topic: clean(rawBrain.topic || subject),
          sections: Array.isArray(rawBrain.sections) ? rawBrain.sections.map(clean).filter(Boolean).slice(0,30) : [],
          definitions: Array.isArray(rawBrain.definitions) ? rawBrain.definitions.map(clean).filter(Boolean).slice(0,30) : [],
          lists: Array.isArray(rawBrain.lists) ? rawBrain.lists.map(clean).filter(Boolean).slice(0,30) : [],
          formulas: Array.isArray(rawBrain.formulas) ? rawBrain.formulas.map(clean).filter(Boolean).slice(0,30) : [],
          examples: Array.isArray(rawBrain.examples) ? rawBrain.examples.map(clean).filter(Boolean).slice(0,30) : [],
          tables: Array.isArray(rawBrain.tables) ? rawBrain.tables.map(clean).filter(Boolean).slice(0,30) : [],
          warnings: Array.isArray(rawBrain.warnings) ? rawBrain.warnings.map(clean).filter(Boolean).slice(0,30) : []
        };

        let rawScenes = Array.isArray(result.scenes) ? result.scenes : [];
        L('✅', 'السيناريو جاهز: ' + rawScenes.length + ' مشهد (بعد ' + Math.round((Date.now() - __t0) / 1000) + ' ث)');
        if (!rawScenes.length) {
          const chunks = String(text || '').split(/(?<=[.!؟:])\s+/).filter(Boolean);
          const groups = [];
          const step = Math.max(1, Math.ceil(chunks.length / 6));
          for (let i = 0; i < chunks.length; i += step) {
            groups.push(chunks.slice(i, i + step).join(' '));
          }

          if (groups.length) {
            rawScenes = groups.slice(0, 8).map((chunk, i) => ({
              title: i === 0 ? 'مقدمة' : ('النقطة ' + (i + 1)),
              on_screen: chunk.slice(0, 180),
              narration: chunk,
              duration: 8,
              example: false
            }));
          } else {
            return jsonResponse({
              error: 'VIDEO_SCRIPT_EMPTY',
              message: 'الـWorker استلم محتوى بدون نص قابل للتحويل إلى سيناريو.',
              diagnostics: {
                geminiResultType: typeof result,
                geminiKeys: result && typeof result === 'object' ? Object.keys(result).slice(0, 30) : [],
                scenesType: result && result.scenes != null ? typeof result.scenes : 'missing',
                scenesCount: Array.isArray(result?.scenes) ? result.scenes.length : 0,
                lectureTextLength: String(text || '').length,
                imageCount: images.length,
                responsePreview: JSON.stringify(result ?? null).slice(0, 1000)
              }
            }, 502);
          }
        }


        // ---- v6.4: make sure every table row has its own spoken line (one batched repair call, only when needed) ----
        try {
          const needFix = [];
          rawScenes.forEach((sc, si) => {
            const bd = sc && Array.isArray(sc.board) ? sc.board : [];
            bd.forEach((blk, bi) => {
              if (!blk || typeof blk !== 'object' || String(blk.type || '').toLowerCase() !== 'table') return;
              const tbRows = boardTableRows(blk.table);
              if (!tbRows.length) return;
              const rs = Array.isArray(blk.row_say) ? blk.row_say : [];
              let ok = true;
              for (let r = 0; r < tbRows.length; r++) { if (!rowSayIsUsable(rs[r])) { ok = false; break; } }
              if (!ok) needFix.push({ id: si + '_' + bi, blk, headers: Array.isArray(blk.table.headers) ? blk.table.headers.slice(0, 6).map((h) => cleanSayText(h, 80)) : [], rows: tbRows, scene: String(sc.title || '') });
            });
          });
          const batch = needFix.slice(0, 8);
          if (batch.length) {
            const fixPrompt =
              'أنت أستاذ جامعي مصري تشرح جداول على السبورة بصوتك. لكل جدول أدناه اكتب مصفوفة row_say بنفس عدد صفوفه وبنفس الترتيب، ' +
              'كل عنصر (من 20 إلى 45 كلمة) هو ما تقوله عن هذا الصف وحده: ابدأ باسم العنصر في العمود الأول ثم اشرح كل خلية في الصف بالترتيب بكلام طبيعي. ' +
              'لا تقفز فوق أي خلية، ولا تكتفِ بذكر الأسماء، ولا تضف معلومة ليست في الجدول، ولا تكتب جملة عامة مثل «نراجع الجدول». نص عادي بدون markdown. ' +
              'أخرج JSON فقط بالشكل {"tables":[{"id":"...","row_say":["...","..."]}]}.\n\n' +
              batch.map((t) => 'id: ' + t.id + '\nالمشهد: ' + t.scene + '\nالأعمدة: ' + t.headers.join(' | ') + '\n' +
                t.rows.map((r, ri) => (ri + 1) + ') ' + r.map((c) => cleanSayText(c, 420)).join(' | ')).join('\n')).join('\n\n');
            const fixed = await callGemini(env, [{ text: fixPrompt }], {
              maxOutputTokens: 16000, responseMimeType: 'application/json', responseSchema: TABLE_ROW_SAY_SCHEMA, temperature: 0.2
            });
            const byId = {};
            (fixed && Array.isArray(fixed.tables) ? fixed.tables : []).forEach((t) => { if (t && t.id && Array.isArray(t.row_say)) byId[String(t.id)] = t.row_say; });
            batch.forEach((t) => {
              const got = byId[t.id];
              if (!got) return;
              const merged = t.rows.map((_, r) => {
                const old = Array.isArray(t.blk.row_say) ? t.blk.row_say[r] : '';
                return rowSayIsUsable(old) ? old : got[r];
              });
              t.blk.row_say = merged;
            });
          }
        } catch (_repairErr) { /* the deterministic per-row fallback below still reads every cell */ }

        // ---- v6.30: «الفكرة بالبلدي» and «المفهوم الأكاديمي» are two separate boards (the model sometimes merges them into one) ----
        try {
          const halfSay = (say) => {
            const sents = String(say || '').split(/(?<=[.!؟?])\s+/).filter(Boolean);
            if (sents.length < 2) return [String(say || ''), ''];
            const mid = Math.ceil(sents.length / 2);
            return [sents.slice(0, mid).join(' '), sents.slice(mid).join(' ')];
          };
          rawScenes.forEach((sc) => {
            if (!sc || !Array.isArray(sc.board)) return;
            const out = [];
            sc.board.forEach((b) => {
              const tx = b && typeof b.text === 'string' ? b.text : '';
              const m1 = /(?:ال)?فكرة[^:：\n]{0,40}بالبلدي\s*[:：]/.exec(tx);
              const m2 = /(?:ال)?مفهوم الأكاديمي[^:：\n]{0,60}[:：]|التعريف الأكاديمي[^:：\n]{0,60}[:：]/.exec(tx);
              if (!b || typeof b !== 'object' || String(b.type || '') === 'note' || !m1 || !m2 || m1.index === m2.index) { out.push(b); return; }
              const first = m1.index < m2.index ? m1 : m2, second = m1.index < m2.index ? m2 : m1;
              const t1 = tx.slice(first.index + first[0].length, second.index).trim();
              const t2 = tx.slice(second.index + second[0].length).trim();
              if (t1.length < 15 || t2.length < 15) { out.push(b); return; }
              const [s1, s2] = halfSay(b.say);
              const folk = first === m1;
              const core = String(b.title || '').replace(/^(?:ال)?(?:مفهوم|تعريف)\s*/, '').trim().slice(0, 60);
              const mk = (isFolk, text, say) => (isFolk
                ? { type: 'info', icon: '💡', title: 'فكرة ' + (core || 'المفهوم') + ' بالبلدي', text, say }
                : { type: 'definition', icon: '📘', badge: 'مهم', title: 'المفهوم الأكاديمي' + (core ? ' ' + core : ''), text, say });
              out.push(mk(folk, t1, s1), mk(!folk, t2, s2));
              if (Array.isArray(b.items) && b.items.length) out[out.length - 1].items = b.items;
            });
            out.forEach((b) => {
              if (b && typeof b === 'object' && typeof b.text === 'string' && /^(?:ال)?(?:مفهوم|تعريف)/.test(String(b.title || '').replace(/^\W+/, ''))) {
                const t2 = b.text.replace(/^\s*(?:ال)?(?:مفهوم|تعريف)[^:：\n]{0,70}[:：]\s*/, '');
                if (t2.length >= 20) b.text = t2;
              }
            });
            sc.board = out;
          });
        } catch (_splitErr) { /* keep the board as the model wrote it */ }

        // ---- v6.23: teacher pass. The model tends to write short, bookish "say" lines. For every scene, one call rewrites ALL its spoken
        // beats (block intros + items) as a real Egyptian teacher: names the thing, explains the academic wording simply, gives an everyday
        // example. Memory-trick notes and tables are left alone (their lines are tied to the screen word for word). ----
        const __pTeacher = (async () => {
        try {
          const STYLE =
            'أمثلة على الأسلوب المطلوب (للأسلوب فقط، لا تنقل محتواها):\n' +
            '• مقدمة: «تخيل إنك سايق عربية بالليل. المحاسبة المالية زي المراية اللي بتبص فيها ورا، بتقولك كسبت كام السنة اللي فاتت. أما الإدارية فهي الكشاف اللي قدامك بينوّر الطريق للمدير جوه الشركة.»\n' +
            '• تعريف أكاديمي: «طيب نربطها بالتعريف الأكاديمي: إعداد وتجهيز بيانات التكاليف وتقديمها للمديرين. ببساطة: المحاسب بيجمع الأرقام ويحللها ويقولهم معناها إيه، عشان يخططوا ويقيّموا الأداء.»\n' +
            '• بند: «توفير المعلومات: يعني نديّ المدير الأرقام المضبوطة اللي يستند عليها. زي مدير عايز يعرف تكلفة التوصيل قبل ما يقرر يفتح خدمة توصيل للبيوت ولا لأ.»\n' +
            '• بند فيه مصطلح: «التكاليف الثابتة يعني المصاريف اللي بتدفعها اشتغلت ولا ما اشتغلتش، زي إيجار المحل.»\n';
          const jobs = [];
          rawScenes.forEach((sc, si) => {
            const bd = sc && Array.isArray(sc.board) ? sc.board : [];
            const beats = [];
            const screen = [];
            bd.forEach((blk, bi) => {
              if (!blk || typeof blk !== 'object') return;
              const ty = String(blk.type || '').toLowerCase();
              if (ty === 'note') return; // the memory trick is spoken exactly as written
              screen.push('[لوحة ' + bi + '] ' + cleanSayText(blk.title, 160) + (blk.text ? ' — ' + cleanSayText(blk.text, 500) : '') + (blk.formula ? ' — ' + cleanSayText(blk.formula, 200) : ''));
              beats.push({ id: bi + '', ref: blk, kind: 'block', title: cleanSayText(blk.title, 160), text: cleanSayText(blk.text || blk.formula, 500), cur: cleanSayText(blk.say, 900) });
              const its = Array.isArray(blk.items) ? blk.items : [];
              if (ty === 'table' || ty === 'fill' || ty === 'formula') return;
              its.forEach((it, ii) => {
                if (!it || typeof it !== 'object' || !(it.label || it.text)) return;
                screen.push('   - ' + cleanSayText(it.label, 120) + ': ' + cleanSayText(it.text, 400));
                beats.push({ id: bi + '.' + ii, ref: it, kind: 'item', title: cleanSayText(it.label, 120), text: cleanSayText(it.text, 400), cur: cleanSayText(it.say, 700) });
              });
            });
            if (beats.length) jobs.push({ si, title: String(sc.title || ''), beats, screen });
          });
          const __queue = jobs.slice(0, 16);
          __diag.teacher.jobs = __queue.length;
          const __runJob = async (j) => {
            try {
              const ep =
                'أنت أستاذ جامعي مصري بتشرح بصوتك لطلبتك على سبورة. أمامك مشهد من محاضرة: «' + j.title + '». اكتب من جديد كلام المدرس (say) لكل مقطع من المقاطع المرقّمة أدناه، بالعامية المصرية الطبيعية.\n' +
                'القواعد: (1) ابدأ كل بند باسمه كما هو مكتوب ولا تقل «البند ده» أو «النظام ده». (2) فسّر الصياغة الأكاديمية بكلام بسيط يفهمه طالب، وقل معنى كل مصطلح (مثل التكاليف الثابتة، السيولة) بجملة من الحياة اليومية. (3) أضف لكل بند رئيسي مثالًا مصريًا قصيرًا (جنيه، سعر، مرتب، محل، مصنع، بيت) دون أرقام غير موجودة في المصدر. (4) ممنوع قراءة المكتوب حرفيًا أو بتغيير كلمة؛ كلامك يزيد على المكتوب ويشرحه. (5) مقاطع type=block: مقدمة قصيرة (25 إلى 60 كلمة) تقول عن ماذا اللوحة، ولو اللوحة تعريف أكاديمي فاحكِ التعريف ثم قل «ببساطة…» وفسّره، ولو فيها «بالبلدي» فاحكِها كاملة بتشبيهها. بدون تعداد بنود اللوحة (تُحكى كل واحدة في مقطعها). (6) مقاطع item: من 30 إلى 60 كلمة لكل بند. (7) لا تضف معلومة أو رقمًا ليس في المصدر. (8) لا كلمات إنجليزية ولا رموز رياضية ولا markdown، والأرقام تُكتب كلامًا إن أمكن. (9) لا تكتب افتتاحًا ولا ختامًا للمشهد. (10) hl: لكل مقطع اكتب في hl أهم مصطلح أو رقم في المكتوب على السبورة لهذا المقطع (من كلمة إلى ثلاث كلمات منقولة حرفيًا كما هي مكتوبة في «المكتوب على السبورة»)؛ ولمقاطع block اكتب حتى ثلاث عبارات مفصولة بـ | ؛ وإن لم يوجد فاتركه فارغًا.\n\n' +
                STYLE + '\nالمكتوب على السبورة بالترتيب:\n' + j.screen.join('\n') + '\n\nالمقاطع المطلوب كتابتها:\n' +
                j.beats.map((b) => 'id: ' + b.id + ' | type=' + b.kind + ' | ' + b.title + (b.text ? ' — ' + b.text : '')).join('\n') +
                '\n\nمقتطف من المصدر للتحقق من المعلومات فقط:\n' + text.slice(0, 8000) +
                '\n\nأخرج JSON فقط: {"beats":[{"id":"...","say":"..."}]} بنفس الأرقام id.';
              let er = null;
              try { er = await callGemini(env, [{ text: ep }], { maxOutputTokens: 12000, responseMimeType: 'application/json', responseSchema: ENRICH_SCHEMA, temperature: 0.5, ...(/gemini-2\.5/.test(String(GEMINI_MODEL)) ? { thinkingConfig: { thinkingBudget: 0 } } : {}) }); }
              catch (_e1) { if (budgetLeft() > 45000 && ![429, 503].includes(_e1 && _e1.status)) er = await callGemini(env, [{ text: ep }], { maxOutputTokens: 12000, responseMimeType: 'application/json', responseSchema: ENRICH_SCHEMA, temperature: 0.5, ...(/gemini-2\.5/.test(String(GEMINI_MODEL)) ? { thinkingConfig: { thinkingBudget: 0 } } : {}) }); else throw _e1; }
              __diag.teacher.ok++; L('👨‍🏫', 'المدرس شرح مشهد «' + String(j.title).slice(0, 28) + '»');
              const byId = {};
              (er && Array.isArray(er.beats) ? er.beats : []).forEach((z) => { if (z && z.id != null && typeof z.say === 'string') byId[String(z.id)] = z.say; });
              const hlById = {};
              (er && Array.isArray(er.beats) ? er.beats : []).forEach((z) => { if (z && z.id != null && typeof z.hl === 'string') hlById[String(z.id)] = z.hl; });
              j.beats.forEach((b) => {
                const got = cleanSayText(byId[b.id], 900);
                const min = b.kind === 'item' ? 120 : 60;
                if (got.length >= min && !sayCopiesBoard(b.title, b.text, got)) { b.ref.say = got; __diag.teacher.replaced++; }
                // yellow highlighter: wrap the model's key phrases in [[ ]] ONLY if they really occur in the written text/label
                const phrases = String(hlById[b.id] || '').split('|').map((q) => q.replace(/\[\[|\]\]/g, '').trim()).filter((q) => q.length >= 3).slice(0, 3);
                phrases.forEach((q) => {
                  ['text', 'label', 'title'].some((f) => {
                    const cur = typeof b.ref[f] === 'string' ? b.ref[f] : '';
                    if (!cur) return false;
                    const k = cur.indexOf(q);
                    if (k < 0 || /\[\[[^\]]*$/.test(cur.slice(0, k)) || (b.kind === 'block' && f === 'title')) return false;
                    b.ref[f] = cur.slice(0, k) + '[[' + q + ']]' + cur.slice(k + q.length);
                    return true;
                  });
                });
              });
            } catch (_one) { __diag.teacher.failed++; L('⚠️', 'المدرس فشل في مشهد ' + (j.si + 1) + ' (status ' + ((_one && _one.status) || '؟') + ')'); __diag.teacher.err = String(_one && _one.message || _one).slice(0, 160); __diag.teacher.st = (_one && _one.status) || 'x'; console.error('teacher pass failed for scene ' + j.si + ':', String(_one && _one.message || _one).slice(0, 300)); }
          };
          // two at a time: many parallel big prompts used to hit the per-minute token limit of the keys (the app then showed Busy / Unavailable)
          const __lane = async () => { while (__queue.length && (budgetLeft() > 4000 || (__diag.teacher.skipped += 0, false))) { const j = __queue.shift(); await __runJob(j); } };
          if (budgetLeft() > 8000) await withBudget(Promise.all([__lane(), __lane()]), budgetLeft()); else __diag.teacher.skipped = __queue.length;
          __diag.teacher.skipped = Math.max(__diag.teacher.skipped, __queue.length);
        } catch (_enrichErr) { console.error('teacher pass failed:', String(_enrichErr && _enrichErr.message || _enrichErr).slice(0, 300)); }
        })();

        // ---- v6.22: every list of 3+ items gets a memory trick right after it (the model often skips it). One batched call. ----
        const __pTrick = (async () => {
        try {
          const LISTY = ['definition', 'info', 'warning', 'example', 'summary', 'steps', 'flow'];
          const needTrick = [];
          rawScenes.forEach((sc, si) => {
            const bd = sc && Array.isArray(sc.board) ? sc.board : [];
            bd.forEach((blk, bi) => {
              if (!blk || typeof blk !== 'object' || !LISTY.includes(String(blk.type || '').toLowerCase())) return;
              const its = (Array.isArray(blk.items) ? blk.items : []).filter((it) => it && (it.label || it.text));
              if (its.length < 3) return;
              const nxt = bd[bi + 1];
              if (nxt && String(nxt.type || '').toLowerCase() === 'note' && /حيلة|للحفظ/.test(String(nxt.title || ''))) return;
              needTrick.push({ id: si + '_' + bi, bd, blk, title: cleanSayText(blk.title, 160), labels: its.map((it) => cleanSayText(it.label || it.text, 90)) });
            });
          });
          const tb = needTrick.slice(0, 10);
          if (tb.length && budgetLeft() > 6000) {
            const tp =
              'أنت أستاذ جامعي مصري. لكل قائمة أدناه اخترع حيلة حفظ قصيرة تساعد الطالب يحفظ عناصرها بالترتيب في الامتحان: جملة أو اختصار مبني على كلمة مميزة من كل عنصر بنفس ترتيبه (مثل «خطط بتكلفة لمسؤول التحليل» لمكونات: موازنات تخطيطية، تكاليف، مسؤولية، تحليل مالي). ' +
              'text: الحيلة نفسها في سطر واحد (حتى 20 كلمة) وتكون كلماتها مأخوذة من عناصر القائمة ولا تخترع معنى جديدًا. say: ابدأ بنفس كلمات الحيلة حرفيًا كما في text ثم اشرح بالعامية في جملتين إزاي كل كلمة بتفكّرك بعنصر (حتى 40 كلمة). نص عادي بدون markdown. ' +
              'أخرج JSON فقط: {"tricks":[{"id":"...","text":"...","say":"..."}]}.\n\n' +
              tb.map((t) => 'id: ' + t.id + '\nعنوان القائمة: ' + t.title + '\nالعناصر بالترتيب: ' + t.labels.join(' | ')).join('\n\n');
            const ft = await withBudget(callGemini(env, [{ text: tp }], { maxOutputTokens: 8000, responseMimeType: 'application/json', responseSchema: MNEMONIC_SCHEMA, temperature: 0.5 }), budgetLeft());
            const tById = {};
            (ft && Array.isArray(ft.tricks) ? ft.tricks : []).forEach((z) => { if (z && z.id) tById[String(z.id)] = z; });
            // insert from the back so earlier indexes stay valid
            tb.slice().reverse().forEach((t) => {
              const g = tById[t.id];
              const tx = g ? cleanSayText(g.text, 160) : '';
              const sy = g ? cleanSayText(g.say, 500) : '';
              if (tx.length < 8 || sy.length < 12) return;
              const at = t.bd.indexOf(t.blk);
              if (at >= 0) t.bd.splice(at + 1, 0, { type: 'note', icon: '💡', title: 'حيلة للحفظ', text: tx, say: sy });
            });
          }
        } catch (_trickErr) { console.error('mnemonic repair failed:', String(_trickErr && _trickErr.message || _trickErr).slice(0, 300)); }
        })();
        await Promise.all([__pTeacher, __pTrick]); // independent of each other, so they run side by side
        result.diag = __diag;
        if (__diag.teacher.skipped) L('⏭️', 'المدرس اتخطى ' + __diag.teacher.skipped + ' مشهد لضيق الوقت');

        // ---- v6.21: items whose spoken line is missing, or only re-reads the board word for word, get a real teacher's
        // explanation (one batched repair call). Without this the voice falls back to «label. text» read straight off the screen. ----
        try {
          const BOX = ['definition', 'info', 'warning', 'example', 'note', 'summary', 'question', 'steps', 'flow'];
          const needItems = [];
          rawScenes.forEach((sc, si) => {
            const bd = sc && Array.isArray(sc.board) ? sc.board : [];
            bd.forEach((blk, bi) => {
              if (!blk || typeof blk !== 'object' || !BOX.includes(String(blk.type || '').toLowerCase())) return;
              const its = Array.isArray(blk.items) ? blk.items : [];
              if (its.length < 2) return;
              its.forEach((it, ii) => {
                if (!it || typeof it !== 'object' || !(it.label || it.text)) return;
                const say = cleanSayText(it.say, 700);
                if (!say || sayCopiesBoard(cleanSayText(it.label, 120), cleanSayText(it.text, 600), say)) {
                  needItems.push({ id: si + '_' + bi + '_' + ii, it, label: cleanSayText(it.label, 120), text: cleanSayText(it.text, 600), block: cleanSayText(blk.title, 160), scene: String(sc.title || '') });
                }
              });
            });
          });
          const ibatch = needItems.slice(0, 60);
          if (ibatch.length && budgetLeft() > 6000) {
            const ip =
              'أنت أستاذ جامعي مصري بتشرح على سبورة بصوتك بالعامية المصرية. لكل بند أدناه اكتب say: كلام المدرس عن البند ده وحده (من 25 إلى 55 كلمة). ' +
              'ابدأ باسم البند نفسه كما هو مكتوب (لا تقل «البند ده» ولا «النظام ده» من غير ما تسمّيه)، ثم اشرحه بكلامك مع سبب أو مثال بسيط من الحياة في مصر، ' +
              'ولا تقرأ المكتوب حرفيًا ولا تكرره، ولا تضف رقمًا أو معلومة مش موجودة في البند. حافظ على المصطلح العلمي بالفصحى. نص عادي بدون markdown ولا كلمات إنجليزية. ' +
              'أخرج JSON فقط: {"items":[{"id":"...","say":"..."}]}.\n\n' +
              ibatch.map((t) => 'id: ' + t.id + '\nالمشهد: ' + t.scene + '\nاللوحة: ' + t.block + '\nاسم البند: ' + t.label + '\nالمكتوب: ' + t.text).join('\n\n');
            const fixedI = await withBudget(callGemini(env, [{ text: ip }], { maxOutputTokens: 16000, responseMimeType: 'application/json', responseSchema: ITEM_SAY_SCHEMA, temperature: 0.4 }), budgetLeft());
            const iById = {};
            (fixedI && Array.isArray(fixedI.items) ? fixedI.items : []).forEach((z) => { if (z && z.id && typeof z.say === 'string') iById[String(z.id)] = z.say; });
            ibatch.forEach((t) => { const got = cleanSayText(iById[t.id], 700); if (got.length >= 25) t.it.say = got; });
          }
        } catch (_itemRepairErr) { console.error('item say repair failed:', String(_itemRepairErr && _itemRepairErr.message || _itemRepairErr).slice(0, 300)); }

        result.scenes = rawScenes.slice(0, 30).map((x, i) => {
          x = x && typeof x === 'object' ? x : {};
          const title = clean(x.title || ('النقطة ' + (i + 1)));
          const onScreen = clean(x.on_screen || x.title || x.explanation || title);
          const narration = clean(x.narration || x.explanation || x.voiceover || x.script || onScreen || title).replace(/\[\[|\]\]/g, '');
          const sectionLabel = clean(x.section_label || '').replace(/\[\[|\]\]/g, '').slice(0, 14);
          const bullets = Array.isArray(x.bullets) ? x.bullets.map(clean).filter(Boolean).slice(0, 6) : [];
          const sourceAnchor = clean(x.source_anchor || '');
          const sourceFacts = Array.isArray(x.source_facts) ? x.source_facts.map(clean).filter(Boolean).slice(0,8) : [];
          const kind = ['theory','definition','list','formula','example','table','summary'].includes(String(x.kind)) ? String(x.kind) : 'theory';
          const allowedVisuals = ['card','cards','steps','flow','compare','formula','worked_example','concept_map','timeline','table','source_image','focus','calc','problem','board'];
          const visualType = allowedVisuals.includes(String(x.visual_type)) ? String(x.visual_type) : (kind === 'definition' ? 'card' : kind === 'formula' ? 'formula' : kind === 'table' ? 'table' : kind === 'example' ? 'worked_example' : kind === 'list' ? 'steps' : 'focus');
          const visualFocus = clean(x.visual_focus || x.title || '');
          const emphasis = Array.isArray(x.emphasis) ? x.emphasis.map(clean).filter(Boolean).slice(0,8) : [];
          const drawSteps = Array.isArray(x.draw_steps) ? x.draw_steps.map(clean).filter(Boolean).slice(0,8) : [];
          const solutionSteps = Array.isArray(x.solution_steps) ? x.solution_steps.slice(0,8).map((z) => ({ step: clean(z?.step || ''), why: clean(z?.why || ''), calculation: clean(z?.calculation || '') })).filter((z) => z.step || z.why || z.calculation) : [];
          const calcSteps = Array.isArray(x.calc_steps) ? x.calc_steps.slice(0,4).map((z) => ({ label: clean(z?.label || ''), formula: clean(z?.formula || ''), numbers: clean(z?.numbers || ''), result: clean(z?.result || '') })).filter((z) => z.label && (z.numbers || z.result)) : [];
          let problem = null;
          if (x.problem && typeof x.problem === 'object') {
            const pTables = (Array.isArray(x.problem.tables) ? x.problem.tables : []).slice(0, 3).map((t) => ({
              title: clean((t && t.title) || ''),
              headers: (Array.isArray(t && t.headers) ? t.headers : []).slice(0, 5).map(clean),
              rows: (Array.isArray(t && t.rows) ? t.rows : []).slice(0, 16).map((r) => (Array.isArray(r) ? r.slice(0, 5).map((c) => clean(c)) : [])).filter((r) => r.length),
            })).filter((t) => t.rows.length);
            const pAnswers = (Array.isArray(x.problem.answers) ? x.problem.answers : []).slice(0, 8).map((z) => ({
              label: clean((z && z.label) || ''), formula: clean((z && z.formula) || ''), numbers: clean((z && z.numbers) || ''), result: clean((z && z.result) || ''),
            })).filter((z) => z.label && (z.numbers || z.result));
            const pStatement = clean(x.problem.statement || '').slice(0, 1200);
            const pRequirement = clean(x.problem.requirement || '').slice(0, 500);
            const pFinal = clean(x.problem.final || '').slice(0, 300);
            if (pStatement || pRequirement || pTables.length || pAnswers.length) problem = { statement: pStatement, requirement: pRequirement, final: pFinal, tables: pTables, answers: pAnswers };
          }
          // ---- teacher-board scenes: sanitise the blocks and BUILD the narration from their "say" parts so the
          // spoken beats always match the on-screen events one to one (block start, then each item / table window) ----
          const BOARD_BOX = ['definition', 'info', 'warning', 'example', 'note', 'summary', 'question', 'steps', 'flow'];
          const bico = (v) => { const t = String(v == null ? '' : v).replace(/[\u0000-\u001f<>*#`\[\]]/g, '').trim(); const a = Array.from(t).slice(0, 3).join(''); return /[A-Za-z0-9\u0600-\u06FF]/.test(a) ? '' : a; };
          const bk = (v, n) => fixTypos(String(v == null ? '' : v)).replace(/¶/g, ' ').replace(/\[\[|\]\]/g, '').replace(/\*\*/g, '').replace(/[#`<>]/g, '').trim().slice(0, n || 600);
          const bkh = (v, n) => fixTypos(String(v == null ? '' : v)).replace(/\*\*/g, '').replace(/[#`<>]/g, '').trim().slice(0, n || 600);
          const grid = (g, maxR, maxC) => (Array.isArray(g) ? g : []).slice(0, maxR).map((r) => (Array.isArray(r) ? r.slice(0, maxC).map((c) => bkh(c, 420)) : [])).filter((r) => r.length);
          let board = [];
          let boardNarration = '';
          if (Array.isArray(x.board) && x.board.length) {
            const parts = [];
            board = x.board.slice(0, 16).map((b0) => {
              b0 = b0 && typeof b0 === 'object' ? b0 : {};
              let type = String(b0.type || 'info').toLowerCase();
              const blk = { type, ...(bico(b0.icon) ? { icon: bico(b0.icon) } : {}), title: bkh(b0.title, 160), badge: /جد/.test(String(b0.badge || '')) ? 'مهم جداً' : (/امتحان/.test(String(b0.badge || '')) ? 'مهم للامتحان' : (/مهم/.test(String(b0.badge || '')) ? 'مهم' : '')) };
              const say = bk(b0.say, 900);
              if (b0.text) blk.text = cutAtWord(bkh(b0.text, 1400), 1100);
              if (type === 'formula') {
                const fx = bkh(b0.formula || b0.text, 300);
                if (fx) { blk.formula = fx; delete blk.text; } else { type = 'info'; blk.type = 'info'; }
              }
              if (type === 'fill') {
                const f = b0.fill && typeof b0.fill === 'object' ? b0.fill : null;
                const headers = f && Array.isArray(f.headers) ? f.headers.slice(0, 6).map((h) => bkh(h, 80)) : [];
                const fin = f ? grid(f.rows_final, 12, 6) : [];
                if (f && headers.length && fin.length) {
                  const bef = grid(f.rows_before, 12, 6);
                  const steps = (Array.isArray(f.steps) ? f.steps : []).slice(0, 6).map((st) => ({
                    col: Math.max(0, Math.min(5, parseInt(st && st.col, 10) || 0)),
                    label: bkh(st && st.label, 100), formula: bkh(st && st.formula, 160),
                    cells: (Array.isArray(st && st.cells) ? st.cells : []).slice(0, 12).map((c) => bkh(c, 120))
                  }));
                  blk.fill = { headers, rows_before: bef, rows_final: fin, steps };
                } else { type = 'info'; blk.type = 'info'; }
              }
              if (type === 'table') {
                const tb = b0.table && typeof b0.table === 'object' ? b0.table : null;
                const rows = tb ? grid(tb.rows, 14, 6) : [];
                if (tb && rows.length) blk.table = { headers: (Array.isArray(tb.headers) ? tb.headers : []).slice(0, 6).map((h) => bkh(h, 80)), rows };
                else { type = 'info'; blk.type = 'info'; }
              }
              if (!['formula', 'table', 'fill'].includes(type) && !BOARD_BOX.includes(type)) { type = 'info'; blk.type = 'info'; }
              if (BOARD_BOX.includes(blk.type)) {
                blk.items = (Array.isArray(b0.items) ? b0.items : []).slice(0, 8).map((it) => {
                  it = it && typeof it === 'object' ? it : { label: String(it || '') };
                  const eq = bk(it.eq, 140);
                  return { ...(bico(it.icon) ? { icon: bico(it.icon) } : {}), label: bkh(it.label, 120), text: cutAtWord(bkh(it.text, 600), 450), ...(eq ? { eq } : {}), say: bk(it.say, 700) };
                }).filter((it) => it.label || it.text || it.eq);
              }
              // beats: block start, then (items | table window)
              blk.say = say || bk(blk.title || blk.text || blk.formula, 300) || 'ننتقل للنقطة التالية';
              if (blk.type === 'note' && blk.text && /حيلة|للحفظ/.test(String(blk.title || ''))) blk.say = bk(readNoteAloud(blk.text), 500);
              else if (blk.type === 'note' && blk.text && !noteSayMatchesText(blk.text, blk.say)) blk.say = bk(readNoteAloud(blk.text), 500);
              parts.push(blk.say);
              if (blk.items && blk.items.length) {
                blk.items.forEach((it) => { it.say = it.say || bk((it.label ? it.label + ': ' : '') + (it.text || it.eq), 500); if (blk.items.length >= 2 && it.label) it.say = ensureNamed(it.label, it.say); parts.push(it.say); });
              } else if (blk.table) {
                // v6.4: one beat per table row (the app reveals each row while its line is spoken)
                const rsIn = Array.isArray(b0.row_say) ? b0.row_say : [];
                blk.row_say = blk.table.rows.map((r, ri) => ensureNamed(r[0], (rowSayIsUsable(rsIn[ri]) ? bk(rsIn[ri], 700) : '') || tableRowSayFallback(blk.table.headers, r)));
                blk.row_say.forEach((t) => parts.push(t));
              } else if (blk.fill) {
                blk.say2 = bk(b0.say2, 1200) || 'ونراجع بيانات الجدول بالتفصيل.';
                parts.push(blk.say2);
              }
              return blk;
            }).filter((b) => b.title || b.text || b.formula || b.table || b.fill || (b.items && b.items.length));
            // v6.6: the model sometimes writes the same box twice (same title, one text is the start of the other).
            // Keep the fuller one (and its items) so the video does not show the box twice or read it twice.
            {
              const nzt = (v) => String(v == null ? '' : v).replace(/\[\[|\]\]/g, '').replace(/\s+/g, ' ').trim();
              const score = (z) => nzt(z.text).length + (z.items ? z.items.length * 120 : 0);
              const out = [];
              board.forEach((b) => {
                const prev = out[out.length - 1];
                if (prev && !b.table && !prev.table && !b.fill && !prev.fill && nzt(b.title) && nzt(b.title) === nzt(prev.title) && nzt(b.text) && nzt(prev.text)) {
                  const a = nzt(prev.text), c = nzt(b.text);
                  if (a.includes(c.slice(0, 60)) || c.includes(a.slice(0, 60))) {
                    const win = score(b) > score(prev) ? b : prev;
                    const lose = win === b ? prev : b;
                    if ((!win.items || !win.items.length) && lose.items && lose.items.length) win.items = lose.items;
                    out[out.length - 1] = win;
                    return;
                  }
                }
                out.push(b);
              });
              board = out;
            }
            board = placeAndFixMnemonics(board, bk);
            autoHighlightItems(board);
            colorizeBoard(board);
            board.forEach((b) => {
              b.say = spokenMath(b.say);
              if (b.say2) b.say2 = spokenMath(b.say2);
              if (b.items) b.items.forEach((it) => { it.say = spokenMath(it.say); });
              if (b.row_say) b.row_say = b.row_say.map(spokenMath);
            });
            // rebuild beats after filtering so counts stay aligned
            const beats = [];
            board.forEach((b) => { beats.push(b.say); if (b.items && b.items.length) b.items.forEach((it) => beats.push(it.say)); else if (b.table && b.row_say && b.row_say.length) b.row_say.forEach((t) => beats.push(t)); else if (b.table || b.fill) beats.push(b.say2); });
            boardNarration = beats.join(' ¶ ');
          }
          let diagram = null;
          if (x.diagram && typeof x.diagram === 'object') {
            const center = clean(x.diagram.center || '');
            const nodes = Array.isArray(x.diagram.nodes) ? x.diagram.nodes.map(clean).filter(Boolean).slice(0,8) : [];
            const relations = Array.isArray(x.diagram.relations) ? x.diagram.relations.map(clean).filter(Boolean).slice(0,8) : [];
            if (center || nodes.length) diagram = { center, nodes, relations };
          }
          let table = null;
          if (x.table && typeof x.table === 'object' && Array.isArray(x.table.headers) && Array.isArray(x.table.rows)) {
            table = {
              headers: x.table.headers.map(clean).filter(Boolean).slice(0, 4),
              rows: x.table.rows.slice(0, 6).map(r => Array.isArray(r) ? r.map(clean).slice(0, 4) : []).filter(r => r.length)
            };
            if (!table.headers.length || !table.rows.length) table = null;
          }
          return {
            title,
            ...(sectionLabel ? { section_label: sectionLabel } : {}),
            on_screen: onScreen,
            bullets,
            narration: boardNarration || narration,
            duration: boardNarration ? Math.max(8, Math.min(300, Math.round(boardNarration.split(/\s+/).length / 2.5))) : Math.max(5, Math.min(300, Number(x.duration) || 8)),
            kind,
            visual_type: (board.length ? 'board' : visualType),
            ...(visualFocus ? { visual_focus: visualFocus } : {}),
            ...(emphasis.length ? { emphasis } : {}),
            ...(drawSteps.length ? { draw_steps: drawSteps } : {}),
            ...(solutionSteps.length ? { solution_steps: solutionSteps } : {}),
            ...(calcSteps.length ? { calc_steps: calcSteps } : {}),
            ...(problem ? { problem } : {}),
            ...(board.length ? { board } : {}),
            ...(diagram ? { diagram } : {}),
            example: !!x.example,
            ...(sourceAnchor ? { source_anchor: sourceAnchor } : {}),
            ...(sourceFacts.length ? { source_facts: sourceFacts } : {}),
            ...(Number.isFinite(Number(x.source_image_index)) ? { source_image_index: Math.max(0, Math.min(images.length - 1, Number(x.source_image_index))) } : {}),
            ...(table ? { table } : {})
          };
        }).filter(x => x.narration);

        if (!result.scenes.length) {
          return jsonResponse({
            error: 'VIDEO_NARRATION_EMPTY',
            message: 'Gemini رجّع مشاهد، لكن لم يوجد نص شرح قابل للاستخدام.',
            diagnostics: {
              sceneCount: rawScenes.length,
              firstSceneKeys: rawScenes[0] && typeof rawScenes[0] === 'object' ? Object.keys(rawScenes[0]).slice(0, 30) : [],
              lectureTextLength: String(text || '').length,
              imageCount: images.length
            }
          }, 502);
        }
        // v6.14: review pass (can be turned off with review:false from the client)
        if (body.review !== false && budgetLeft() > 15000) {
          try {
            const rv = await withBudget(reviewScenesAgainstSource(env, result.scenes, text), Math.min(40000, budgetLeft()));
            if (rv && rv.scenes) { result.scenes = rv.scenes; result.review = { corrections_applied: rv.applied }; L('🔎', 'المراجعة صلّحت ' + rv.applied + ' غلطة'); } else L('⏭️', 'المراجعة اتخطت (الوقت)');
          } catch (_) { /* the unreviewed script is still valid */ }
        }
        try { result.audit = auditBoardScenes(result.scenes, text); } catch (_) { result.audit = []; }
        L('🏁', 'الجزء خلص في ' + Math.round((Date.now() - __t0) / 1000) + ' ث');
        result.log = __log.concat(GEMINI_EVENTS.filter((e) => e.q > __ev0)).sort((a, b) => a.t - b.t).slice(-70).map((e) => ({ s: Math.round((e.t - __t0) / 100) / 10, i: e.i, m: e.m }));
        result.keys = keysSnapshot(env);
        return jsonResponse(result);
      }

      // ---- v6.9: rewrite ONE scene's spoken lines in Egyptian colloquial (used by the per-point "regenerate" button) ----
      if (mode === 'video_rewrite_scene') {
        const beatsIn = Array.isArray(body.beats) ? body.beats.map((b) => String(b || '').replace(/\s+/g, ' ').trim().slice(0, 1500)).filter(Boolean).slice(0, 60) : [];
        const sceneTitle = String(body.title || '').trim().slice(0, 200);
        const screenText = String(body.screen || '').trim().slice(0, 6000);
        if (!beatsIn.length) return jsonResponse({ error: 'لا يوجد نص للشرح' }, 400);
        const rwPrompt =
          'أنت مدرس جامعي مصري بيشرح لطلبته في قاعة بالعامية المصرية الطبيعية. معاك شرح مكتوب لنقطة واحدة في فيديو، مقسوم لفقرات، وكل فقرة بتتقال لما حاجة معينة تظهر على السبورة. ' +
          'أعد كتابة كل فقرة بالعامية المصرية كأنك بتشرحها بكلامك، مش بتقرأها. القواعد: (1) نفس عدد الفقرات ونفس ترتيبها بالضبط. (2) نفس المعنى ونفس الأرقام، ولا تضف معلومة أو رقمًا غير موجود. ' +
          '(3) ممنوع قراءة المكتوب على السبورة بنصه؛ اشرحه ببساطة ومعاه مثال من الحياة اليومية لما يناسب، ثم اربطه بالمصطلح. (4) المصطلحات العلمية تفضل بالفصحى زي ما هي ومن غير تبديل في المعنى (مثلًا «الأثمان» غير «الائتمان»). ' +
          '(5) طول كل فقرة قريب من طول الأصلية (±30%). (6) نص عادي من غير markdown ولا رموز، ولا أي تعليمات عن الأداء أو اللهجة. ' +
          'أخرج JSON فقط بالشكل {"beats":["...","..."]}.\n\n' +
          'عنوان النقطة: ' + sceneTitle + '\n\nالمكتوب على السبورة (للسياق فقط):\n' + screenText + '\n\nالفقرات الحالية:\n' +
          beatsIn.map((b, i) => (i + 1) + ') ' + b).join('\n');
        let rw = null;
        try {
          rw = await callGemini(env, [{ text: rwPrompt }], {
            maxOutputTokens: 12000, responseMimeType: 'application/json', temperature: 0.5,
            responseSchema: { type: 'OBJECT', properties: { beats: { type: 'ARRAY', items: { type: 'STRING' } } }, required: ['beats'] }
          });
        } catch (e) { return jsonResponse({ error: 'تعذر إعادة كتابة الشرح مؤقتًا: ' + String(e && e.message || e).slice(0, 200) }, 503); }
        const outBeats = rw && Array.isArray(rw.beats) ? rw.beats.map((b) => String(b || '').replace(/\[\[|\]\]/g, '').replace(/\s+/g, ' ').trim()) : [];
        if (outBeats.length !== beatsIn.length || outBeats.some((b) => !b)) return jsonResponse({ error: 'الشرح الجديد رجع بعدد فقرات مختلف، جرّب تاني.' }, 502);
        return jsonResponse({ beats: outBeats });
      }

      // ---- Egyptian voices from Gemini's Extended Voice Library ----
      if (mode === 'video_voices') {
        const vr = await geminiFetch(env, `${GEMINI_FILES_BASE}/v1beta/voices?language_code=ar-EG&page_size=100`, { method: 'GET', headers: {} }, true);
        if (!vr.ok) return jsonResponse({ voices: [], error: 'تعذّر تحميل الأصوات (' + vr.status + ')' });
        const vd = await vr.json();
        return jsonResponse({ voices: (vd.voices || []).map((v) => ({ id: String(v.id || ''), name: String(v.display_name || v.displayName || v.id || ''), gender: String(v.gender || '') })).filter((v) => v.id) });
      }

      // ---- AI video narration audio: real Gemini TTS WAV -----------------
      // Generates one Arabic WAV from the final narration. The browser then
      // combines this audio track with the visual canvas recording.
      if (mode === 'video_tts') {
        const narration = String(body.narration || '').trim().slice(0, 14000);
        const voice = String(body.voice || 'Kore').trim().slice(0, 120);
        const style = String(body.style || 'clear, warm, patient university teacher').trim().slice(0, 300);
        if (!narration) return jsonResponse({ error: 'نص الشرح الصوتي مطلوب' }, 400);
        if (!env.GEMINI_API_KEY) return jsonResponse({ error: 'GEMINI_API_KEY غير مضبوط في Worker' }, 503);

        const ttsUrl = 'https://generativelanguage.googleapis.com/v1beta/models/gemini-3.8-flash-tts:generateContent';
        // v6.8: the old English direction ("Say in a warm, relaxed Egyptian Arabic...") was being READ ALOUD at the start of every
        // TTS chunk. The dialect now comes from the narration text itself (written in Egyptian colloquial), so nothing is prepended.
        // Send dialect:true from the client only if you want to experiment with a direction line again.
        const spokenText = body.dialect === true
          ? 'Egyptian Arabic accent. Speak only the transcript after the colon, never the instruction itself: ' + fixPronunciation(narration)
          : fixPronunciation(narration);
        // v6.17: EVERY voice (also the Egyptian ones from the voice library) goes through the documented shape
        // { prebuiltVoiceConfig: { voiceName } }. Before, only Kore/Puck/Charon/Aoede did; any other id was sent as { voice },
        // which the API ignores, so the request fell back to a default (non-Egyptian) voice that could also change between chunks.
        // The old shape is kept only as a fallback if the API answers 400 for the documented one.
        // v6.19: optional cache. Bind a KV namespace named TTS_CACHE and the same voice + same text never costs a second TTS call
        // (re-generating one point only pays for the sentences that really changed). Without the binding nothing changes.
        let cacheKey = '';
        if (env.TTS_CACHE) {
          try {
            const dg = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(voice) + '|' + spokenText));
            cacheKey = 'tts:' + Array.from(new Uint8Array(dg)).map((b) => b.toString(16).padStart(2, '0')).join('');
            const hit = await env.TTS_CACHE.get(cacheKey);
            if (hit) return jsonResponse({ mimeType: 'audio/wav', sampleRate: 24000, audioBase64: hit, voice, voiceShape: 'cached', cached: true });
          } catch (_) { cacheKey = ''; }
        }
        const voiceShapes = [{ prebuiltVoiceConfig: { voiceName: voice } }];
        if (!/^[A-Z][a-z]+$/.test(voice)) voiceShapes.push({ voice });
        const buildTtsBody = (vc) => JSON.stringify({
          // speech_metadata.style is never read aloud (Gemini 3.8 TTS treats `text` as the verbatim transcript).
          contents: [{ role: 'user', parts: [{ text: spokenText, speech_metadata: { style: 'Egyptian Arabic, Cairo colloquial, friendly teacher' } }] }],
          generationConfig: { responseModalities: ['AUDIO'], speechConfig: { voiceConfig: vc } }
        });
        let ttsRes = null;
        let shapeUsed = 0;
        for (let si = 0; si < voiceShapes.length; si++) {
          shapeUsed = si;
          const ttsBody = buildTtsBody(voiceShapes[si]);
          for (let ta = 0; ta < 3; ta++) {
            try {
              ttsRes = await geminiFetch(env, ttsUrl, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: ttsBody }, true);
            } catch (_) { ttsRes = null; }
            if (ttsRes && ttsRes.ok) break;
            const stt = ttsRes ? ttsRes.status : 0;
            if (ttsRes && ![429, 500, 502, 503, 504, 524].includes(stt)) break;
            if (ta < 2) { try { if (ttsRes) await ttsRes.text(); } catch (_) {} await new Promise((r) => setTimeout(r, ta === 0 ? 1500 : 4000)); }
          }
          if (ttsRes && ttsRes.ok) break;
          if (!(ttsRes && ttsRes.status === 400 && si < voiceShapes.length - 1)) break;
          try { await ttsRes.text(); } catch (_) {}
        }
        if (!ttsRes) return jsonResponse({ error: 'تعذر الاتصال بخدمة الصوت مؤقتًا. اضغط «استكمال» بعد قليل.' }, 503);
        if (!ttsRes.ok) {
          const detail = (await ttsRes.text()).slice(0, 800);
          await recordAiHealth(env, false, ttsRes.status, detail);
          return jsonResponse({ error: 'تعذر إنشاء الصوت العربي' + (detail ? ': ' + detail : '') }, [429, 500, 502, 503, 504, 524].includes(ttsRes.status) ? 503 : 502);
        }

        const ttsData = await ttsRes.json();
        const part = ttsData?.candidates?.[0]?.content?.parts?.find(p => p?.inlineData?.data);
        const audioBase64 = part?.inlineData?.data;
        if (!audioBase64) return jsonResponse({ error: 'Gemini لم يُرجع ملفًا صوتيًا صالحًا.' }, 502);

        if (env.TTS_CACHE && cacheKey) { try { await env.TTS_CACHE.put(cacheKey, audioBase64, { expirationTtl: 60 * 60 * 24 * 60 }); } catch (_) { /* cache is optional */ } }
        return jsonResponse({
          mimeType: 'audio/wav',
          sampleRate: 24000,
          audioBase64,
          voice,
          voiceShape: shapeUsed === 0 ? 'prebuilt' : 'legacy'
        });
      }

      // ---- compose_document: turn a student's raw notes into a full,
      // organized lecture (title + sections), used to export a PDF/Word file ----
      if (mode === 'compose_document') {
        const notes = (body.notes || '').trim();
        const composeImages = Array.isArray(body.images) ? body.images.slice(0, 15) : [];
        if (!notes && !composeImages.length) return jsonResponse({ error: 'notes are required' }, 400);
        const subject = body.subject || 'المادة';
        const requestedTitle = (body.title || '').trim();
        const useAiKnowledge = body.use_ai_knowledge === true;
        // raised from 20000: the app now sends full lecture text inside `notes`
        const trimmedNotes = notes.slice(0, 45000);

        let cacheKey = null;
        if (env.QUIZ_KV) {
          const fingerprint = trimmedNotes + '|compose_document|' + subject + '|' + requestedTitle + '|' + (useAiKnowledge ? 'ai' : 'noai') +
            '|' + composeImages.map((i) => (i.data || '').slice(0, 200)).join(',');
          cacheKey = 'cache:' + (await sha256Hex(fingerprint));
          const cached = await env.QUIZ_KV.get(cacheKey);
          if (cached) return jsonResponse(JSON.parse(cached));
        }

        const ip = requestIp;
        const rlUser = await verifyRealUser(request, env);
        const limitMsg = await checkRateLimit(env, ip, rlUser && rlUser.uid);
        if (limitMsg) return jsonResponse({ error: limitMsg }, 429);

        const instructions =
          "You are a university teaching assistant turning the given material (lecture text and/or a student's rough notes) into a clean, well-organized lecture document. " +
          'Expand each point into clear explanatory text (do not just repeat it as-is). ' +
          'If a [تعليمات] block is present at the start of the input, follow it exactly. ' +
          'Content that comes from the lecture material must stay accurate to it and never contradict it. ' +
          (useAiKnowledge
            ? 'You ARE allowed and expected to add extra accurate explanations, examples and context from your own knowledge, but put every such addition in its OWN separate section whose heading starts with "إضافة:" so it is clearly distinguishable from the lecture content. Do not mix added material into the lecture sections. '
            : 'Do not add facts beyond the given material. ') +
          'Respond with ONLY valid JSON, no markdown fences, no commentary. ' +
          'JSON shape: {"title":"...","sections":[{"heading":"...","paragraphs":["...","..."],"bullets":["...","..."]}]}. ' +
          'Each section should use paragraphs or bullets or both, whichever fits the content best. Aim for 4 to 10 sections depending on how much material there is. ' +
          "Write in Arabic if the material is in Arabic, otherwise match the material's language." +
          (requestedTitle
            ? ` Use this as the document title, lightly polished if needed: "${requestedTitle}".`
            : ' Come up with a clear, specific title yourself.') +
          `\n\nSubject: ${subject}\nMaterial:\n\n${trimmedNotes}` +
          (composeImages.length ? '\n\n(Some lectures are scanned - read their text from the attached page images.)' : '');

        const composeParts = [{ text: instructions }];
        for (const img of composeImages) {
          if (img && img.data) composeParts.push({ inlineData: { mimeType: img.mimeType || 'image/jpeg', data: img.data } });
        }
        const result = await callGemini(env, composeParts);

        if (cacheKey && env.QUIZ_KV) {
          await env.QUIZ_KV.put(cacheKey, JSON.stringify(result), { expirationTtl: CACHE_TTL_SECONDS });
        }

        return jsonResponse(result);
      }

      // ---- AI-backed modes below ----
      const lectureText = (body.text || '').trim();
      const images = Array.isArray(body.images) ? body.images.slice(0, 25) : [];
      const subject = body.subject || 'المادة';
      const count = Math.min(Math.max(parseInt(body.count) || 10, 1), 25);
      const difficulty = ['easy', 'medium', 'hard'].includes(body.difficulty) ? body.difficulty : 'medium';
      const question = (body.question || '').trim();

      if (!lectureText && !images.length) {
        if (mode === 'ask') {
          return jsonResponse({ error: 'تعذّر قراءة محتوى المحاضرة. أعد فتح المحاضرة أو انتظر اكتمال تحميل الملف ثم جرّب سؤال AI مرة أخرى.' }, 400);
        }
        return jsonResponse({ error: 'محتوى المحاضرة أو صور الصفحات مطلوبة' }, 400);
      }

      const maxChars = mode === 'summary' ? 90000 : (mode === 'ask' ? 150000 : 40000);
      const trimmedText = lectureText.slice(0, maxChars);

      // Cache key: based on content + mode + params. Skip caching for 'ask' (unique per question).
      let cacheKey = null;
      if (mode !== 'ask' && env.QUIZ_KV) {
        const fingerprint = (trimmedText || '') + '|' + images.map((i) => (i.data || '').slice(0, 200)).join(',') +
          '|' + mode + '|' + difficulty + '|' + count + '|' + subject + '|pv:' + (PROMPT_VERSIONS[mode] || '1');
        cacheKey = 'cache:' + (await sha256Hex(fingerprint));
        const cached = await env.QUIZ_KV.get(cacheKey);
        if (cached) return jsonResponse(JSON.parse(cached));
      }

      // Only requests that actually need a fresh Gemini call count against the
      // per-student rate limit — cached results above are free.
      const ip = requestIp;
      const rlUser = await verifyRealUser(request, env);
        const limitMsg = await checkRateLimit(env, ip, rlUser && rlUser.uid);
      if (limitMsg) return jsonResponse({ error: limitMsg }, 429);

      const difficultyNote = {
        easy: 'Keep questions at an easy, definition/recall level — direct facts stated in the material.',
        medium: 'Keep questions at a medium level — require understanding and applying a concept, not just recall.',
        hard: 'Keep questions hard — require analysis, comparing concepts, or multi-step reasoning across the material.',
      }[difficulty];

      let instructions;
      if (mode === 'summary') {
        instructions =
          'You are summarizing university lecture material for a student to revise from. ' +
          'Respond with ONLY valid JSON, no markdown fences, no commentary. ' +
          'JSON shape: {"overview":"2-3 sentence overview","key_points":["point 1", ...],"terms":[{"term":"...","meaning":"..."}]}. ' +
          'Write in Arabic if the content is in Arabic, otherwise match the source language. Be concrete, not generic.\n\n' +
          `Subject: ${subject}\nSummarize the following lecture content` +
          (images.length ? ' (read the text in the attached scanned pages):' : `:\n\n${trimmedText}`);
      } else if (mode === 'flashcards') {
        instructions =
          'You are creating spaced-repetition flashcards from university lecture material. ' +
          'Respond with ONLY valid JSON, no markdown fences, no commentary. ' +
          'JSON shape: {"cards":[{"front":"short question or term","back":"concise answer/definition"}]}. ' +
          'Write in Arabic if the content is in Arabic, otherwise match the source language. Keep each card short and focused on ONE fact.\n\n' +
          `Subject: ${subject}\nGenerate exactly ${count} flashcards from this lecture content` +
          (images.length ? ' (read the text in the attached scanned pages):' : `:\n\n${trimmedText}`);
      } else if (mode === 'video_script') {
        instructions =
          'You are an expert Arabic university lecturer creating a visually clear explainer video from the supplied lecture, in the style of a polished educational infographic: clear heading, organized cards, relevant icons, arrows only when the source supports a relationship, and readable concise on-screen text. ' +
          'Before planning scenes, inspect the full page count, text density, difficulty, and the number and variety of practical questions. Estimate a realistic duration from the amount of teaching actually needed. There is NO fixed target duration and NO universal 8-minute cap: short/simple files should produce short videos, while long, dense, or difficult files must receive enough time for complete teaching even if the video exceeds 8 minutes. Never pad a short video and never rush or omit content to meet a time target. ' +
          'Teach the supplied file faithfully and comprehensively. Explain every distinct concept, definition, objective, characteristic, classification, rule, formula, note, comparison, and meaningful exception in the source. Do NOT summarize in place of teaching, do NOT omit important details to shorten the video, and do NOT add a recap/summary scene unless the source itself requires one. Avoid only redundant repetition. Never invent facts, labels, numbers, categories, or relationships not supported by the source. If a detail is unclear or missing, say so or leave it out. ' +
          'PART 1 - theory: cover all meaningful theory from the file in coherent, well-paced visual infographic scenes. Use clear headings, organized cards, readable concise on-screen text, relevant icons, tables, and diagrams only where the source supports the relationship. Narration should teach the idea, not merely read bullets. ' +
          'PART 2 - practical (MANDATORY whenever the lecture contains solved examples, exercises, problems, calculations, journal entries, numerical tables, or case studies): inspect every practical item in source order and identify which ones test genuinely different methods, rules, or cases. Teach every distinct method and every meaningful variation. When several questions are essentially the same pattern and use the same steps, solve at least two representative questions in detail (prefer a straightforward one and a meaningfully varied one) and do not spend equal time repeating the identical procedure for every duplicate. Do not skip a question if it introduces a new rule, exception, data interpretation, or solution step. Explicitly indicate which repeated pattern is being demonstrated, without pretending that an unshown question was solved. ' +
          'For each selected/unique source problem, show the actual question and data from the lecture, then teach the solution step by step. Explain WHY each step is done, which rule is used, and how the numbers lead to the result, like a teacher writing on a board. Preserve source numbers, formulas, account names, dates, units, and final answers exactly. Do not replace a source problem with a generic summary. ' +
          'Do not add invented examples merely to fill time. An extra AI-created practice example is allowed only when it teaches a distinct useful variation that is not covered by source questions; label it clearly "مثال تدريبي إضافي من إنشاء AI" and never imply it came from the file. If the lecture has no practical part, do NOT invent one. ' +
          'Set scene count and narration length according to content complexity, not a preset slide count or duration ceiling. Keep closely related theory points together when that improves understanding, but give complex ideas and multi-step solutions enough screen time and separate scenes for legibility. The total duration is an estimate, not a constraint: prioritize complete, accurate teaching over hitting a number of minutes. ' +
          'For theory scenes: use a clear heading, 2-5 concise on-screen points, a meaningful visual metaphor/icon, and natural explanatory narration of sufficient depth for the concept. Do not simply read the bullets. Diagrams and arrows are allowed only when the relationship is explicit in the source. ' +
          'For practical source scenes use kind "example", "table", or "formula" as appropriate and include source_image_index whenever a source page image contains the practical material. For AI-created practice use kind "similar_example" and source_image_index should be omitted. ' +
          'Each practical scene should include enough bullets to show data, each solution step, the reason/rule, and final result. Use a field "solution_steps" when useful: [{"step":"...","why":"...","calculation":"..."}]. For similar_example also include "generated_example":true. ' +
          'Respond with ONLY valid JSON, no markdown fences, no commentary. ' +
          'JSON shape: {"slides":[{"kind":"theory|example|table|formula|similar_example","title":"...","bullets":["..."],"narration":"...","solution_steps":[{"step":"...","why":"...","calculation":"..."}],"generated_example":false,"source_image_index":0}]}. ' +
          'Write in Arabic if the content is in Arabic, otherwise match the source language.\n\n' +
          `Subject: ${subject}\nTurn this lecture content into the FULL teaching video script` +
          (images.length ? ' (read the text in the attached scanned pages and use the actual page visuals for practical scenes):' : `:\n\n${trimmedText}`);
      } else if (mode === 'ask') {
        if (!question) return jsonResponse({ error: 'question is required for ask mode' }, 400);
        const dual = body.dual === true;
        const safety =
          'SAFETY CHECK FIRST: if the student\'s message contains insults, profanity, harassment, or abuse (directed at you, the app, staff, or anyone else), ' +
          'set "flagged" to true and leave all answer fields as empty strings — do not engage with or reference the abusive content at all. Otherwise set "flagged" to false. ';
        if (dual) {
          instructions =
            'You are a patient, knowledgeable private tutor answering a student\'s question about their lecture. ' +
            'IMPORTANT about the lecture content: it was extracted automatically from a PDF, so the text may be out of order, split into fragments, have Arabic words broken or reversed, or miss content that only exists in page images. ' +
            'Read the WHOLE content carefully, match the question by meaning (synonyms, different wording, Arabic spelling variants like أ/ا and ة/ه, or the same idea in English/Arabic), and rebuild fragmented sentences before deciding. ' +
            'Your answer has TWO clearly separated parts: ' +
            '(A) "from_lecture": what the LECTURE CONTENT below itself says about the question — answer it directly and completely using only the lecture, in clear plain language, ' +
            'quoting the lecture\'s own terms, definitions, steps and numbers where relevant (roughly 3 to 7 sentences; use short numbered lines like "1) ..." if the answer has steps or several points). ' +
            'If the lecture covers the topic only partly or indirectly, give what it does say and state clearly which part it does not mention. ' +
            'ONLY if, after a thorough search, the topic is truly absent, set from_lecture to "المحاضرة مش بتتكلم عن النقطة دي بشكل مباشر." — never use this when related content exists. '+
            '(B) "from_gemini": what YOU add from your own general knowledge to make the answer more complete and easier to understand — a fuller explanation, a helpful real-world example, ' +
            'important details or common exam pitfalls that the lecture leaves out (roughly 3 to 7 sentences). Do NOT just repeat part A, and it must stay consistent with the lecture; if you know of a difference from the lecture, mention it politely. ' +
            'If the lecture does not cover the question, from_gemini must give the complete answer from your own knowledge. ' +
            'If the question is trivial and there is truly nothing useful to add, keep from_gemini to one short sentence. ' +
            safety +
            'Formatting: NEVER use markdown (no **bold**, no #headers, no asterisks). Plain text only; simple numbered lines like "1) ..." are allowed. ' +
            'Respond with ONLY valid JSON, no markdown fences, no commentary. JSON shape: {"flagged":false,"from_lecture":"...","from_gemini":"..."}. ' +
            'Answer in Arabic if the question is in Arabic, otherwise match the question language.\n\n' +
            `Subject: ${subject}\nStudent question: ${question}\n\nLecture content` +
            (images.length
              ? (trimmedText ? `:\n\n${trimmedText}\n\n(The attached images are the lecture's pages - use them too, they may contain content missing from the text above.)`
                             : ' (read the text in the attached scanned pages):')
              : `:\n\n${trimmedText}`);
        } else {
        instructions =
          'You are a patient private tutor chatting with a student about their lecture, like a WhatsApp conversation — NOT writing an article. ' +
          'Use the given lecture content as your source of truth (you may also draw on general subject knowledge to explain better, ' +
          'but stay consistent with what the lecture says). ' +
          safety +
          'STRICT rules for non-abusive questions: ' +
          '(1) Default answer length is SHORT — 2 to 5 sentences. If the question is just "what does X mean / define X", give ONLY a short plain-language definition, nothing else — no example unless asked. ' +
          '(2) Only give a worked example if the student is asking about a rule/law/problem they are confused about, or explicitly asks for an example — and even then keep it to ONE compact example, not multiple paragraphs. ' +
          '(3) NEVER use markdown formatting of any kind — no **bold**, no #headers, no bullet asterisks, no numbered-list markers. Plain conversational sentences only, like you are texting a friend. ' +
          '(4) End with a short, casual one-line offer like "قولّي لو عايز مثال" ONLY if you did not already give one — do not pad the answer with this every time. ' +
          '(5) If the student says something like "still don\'t get it" or asks for another example, give ONE different, simpler concrete example — still short. ' +
          'If the lecture genuinely does not cover what they are asking, say so honestly in one line instead of guessing. ' +
          'Respond with ONLY valid JSON, no markdown fences, no commentary. JSON shape: {"flagged":false,"answer":"..."}. ' +
          'Answer in Arabic if the question is in Arabic, otherwise match the question language.\n\n' +
          `Subject: ${subject}\nStudent question: ${question}\n\nLecture content` +
          (images.length ? ' (read the text in the attached scanned pages):' : `:\n\n${trimmedText}`);
        }
      } else {
        instructions =
          'You are an exam-question generator for a university lecture. ' +
          'Respond with ONLY valid JSON, no markdown fences, no commentary. ' +
          'JSON shape: {"questions":[{"type":"mcq","question":"...","options":["A","B","C","D"],"correct_index":0,"explanation":"..."}]}. ' +
          'Mix mcq and short_answer types (short_answer omits options/correct_index and instead has "model_answer"). ' +
          difficultyNote + ' ' +
          'Base every question strictly on the given lecture content. Write questions in Arabic if the content is in Arabic, otherwise match the source language.\n\n' +
          `Subject: ${subject}\nGenerate exactly ${count} exam questions` +
          (images.length ? ' from these scanned lecture pages (read the text in the images):' : ` from this lecture content:\n\n${trimmedText}`);
      }

      const parts = [{ text: instructions }];
      for (const img of images) {
        if (img && img.data) parts.push({ inlineData: { mimeType: img.mimeType || 'image/jpeg', data: img.data } });
      }

      // ---- ask mode gets its own handling: Gemini's own safety filters often
      // block a response outright when the question itself is abusive, which
      // would otherwise throw and skip logging/moderation entirely. Treat any
      // failure here as flagged content rather than a generic technical error. ----
      if (mode === 'ask') {
        const studentName = (body.student || 'غير معروف').toString().slice(0, 60);
        let result;
        let flagged = false;
        try {
          result = await callGemini(env, parts);
          flagged = !!result.flagged;
          if (body.dual === true && !flagged) {
            const fl = String(result.from_lecture || '').trim();
            const fg = String(result.from_gemini || '').trim();
            result = {
              flagged: false,
              from_lecture: fl,
              from_gemini: fg,
              answer: '📘 من المحاضرة:\n' + fl + '\n\n✨ من Gemini:\n' + fg,
            };
          }
        } catch (e) {
          if (e && e.safetyBlocked) {
            flagged = true;
            result = { answer: '' };
          } else {
            // quota / network / bad JSON etc. is NOT student misconduct:
            // never log it as abuse and never count it toward an auto-ban.
            throw e;
          }
        }

        if (env.QUIZ_KV) {
          const rawLog = await env.QUIZ_KV.get('ai_log');
          const logList = rawLog ? JSON.parse(rawLog) : [];
          logList.push({
            at: Date.now(), ip, student: studentName, subject,
            question: (body.raw_question ? String(body.raw_question).slice(0, 500) : question),
            answer: flagged ? '' : (result.answer || ''), flagged,
          });
          await env.QUIZ_KV.put('ai_log', JSON.stringify(logList.slice(-300))); // keep last 300
        }

        if (flagged) {
          const AUTO_BAN_AFTER = 2; // flagged messages from the same device before auto-ban
          let offenseCount = 1;
          if (env.QUIZ_KV) {
            const flagKey = 'flag_count:' + ip;
            const countRaw = await env.QUIZ_KV.get(flagKey);
            offenseCount = (countRaw ? parseInt(countRaw) : 0) + 1;
            await env.QUIZ_KV.put(flagKey, String(offenseCount), { expirationTtl: 60 * 60 * 24 }); // offense count resets after a clean day
          }

          if (offenseCount >= AUTO_BAN_AFTER) {
            if (env.QUIZ_KV) {
              const bannedRaw2 = await env.QUIZ_KV.get('banned_users');
              const bannedList2 = bannedRaw2 ? JSON.parse(bannedRaw2) : [];
              if (bannedList2.indexOf(ip) === -1) bannedList2.push(ip);
              await env.QUIZ_KV.put('banned_users', JSON.stringify(bannedList2));
            }
            return jsonResponse({ flagged: true, answer: 'تم حظرك تلقائياً من استخدام الذكاء الاصطناعي بسبب تكرار الإساءة.' });
          }

          return jsonResponse({
            flagged: true,
            answer: 'ممنوع استخدام ألفاظ أو أسلوب مسيء — الرجاء الالتزام بالأدب. تكرار ده هيؤدي لحظرك تلقائياً من استخدام الذكاء الاصطناعي.',
          });
        }

        return jsonResponse(result);
      }

      const result = await callGemini(env, parts);

      if (cacheKey && env.QUIZ_KV) {
        await env.QUIZ_KV.put(cacheKey, JSON.stringify(result), { expirationTtl: CACHE_TTL_SECONDS });
      }

      return jsonResponse(result);
    } catch (e) {
      const status = e && e.status === 429 ? 429 : 502;
      return jsonResponse({ error: e && e.message ? e.message : String(e) }, status);
    }
  },
};
async function handleRequest(request, env) { return __handler.fetch(request, env); }
