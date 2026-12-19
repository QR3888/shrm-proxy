/**
 * The Grey Gym — SHRM Proxy
 * api/confirm-onetime-checkout.js
 *
 * LOCAL COPY ONLY — not committed, pushed, or deployed by this change. Angelo
 * reviews and pushes shrm-proxy changes himself.
 *
 * Tells the app whether a one-time Checkout Session has already been applied.
 * This endpoint NEVER grants access itself — it only reads the ledger that
 * api/stripe-webhook.js writes to (the onetime_purchases table), so the
 * webhook stays the single place access is decided, exactly as required.
 *
 * Mirrors api/create-onetime-checkout-session.js for CORS, shared-secret auth,
 * rate limiting, and non-leaking error handling.
 */

const ALLOWED_ORIGINS = new Set([
  'https://the-grey-gym-shrm-study-app.vercel.app',
  'https://shrm.thegreygym.com',
]);

// Rate limit: 20 requests per IP per rolling 60-second window (higher than the
// checkout-creation endpoint since this is polled a handful of times per
// return from Stripe).
const RATE_LIMIT_MAX    = 20;
const RATE_LIMIT_WINDOW = 60 * 1000; // ms

// ── In-memory rate limit store ────────────────────────────────────────────────
const rateLimitStore = new Map();

function isRateLimited(ip) {
  const now  = Date.now();
  const hits = rateLimitStore.get(ip) || [];

  const recent = hits.filter(t => now - t < RATE_LIMIT_WINDOW);

  if (recent.length >= RATE_LIMIT_MAX) {
    rateLimitStore.set(ip, recent);
    return true;
  }

  recent.push(now);
  rateLimitStore.set(ip, recent);

  if (rateLimitStore.size > 500) {
    for (const [key, timestamps] of rateLimitStore) {
      if (timestamps.every(t => now - t >= RATE_LIMIT_WINDOW)) {
        rateLimitStore.delete(key);
      }
    }
  }

  return false;
}

function setCorsHeaders(res, origin) {
  if (origin && ALLOWED_ORIGINS.has(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
  }
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-TGG-Auth');
  res.setHeader('Vary', 'Origin');
}

export default async function handler(req, res) {
  const origin = req.headers['origin'] || '';
  if (req.method === 'OPTIONS') {
    setCorsHeaders(res, origin);
    return res.status(204).end();
  }

  setCorsHeaders(res, origin);

  if (!ALLOWED_ORIGINS.has(origin)) {
    console.warn('[confirm-onetime-checkout] Rejected request from origin:', origin || '(none)');
    return res.status(403).json({ error: 'Forbidden' });
  }

  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST, OPTIONS');
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const proxySecret = process.env.TGG_PROXY_SECRET;
  const authHeader  = req.headers['x-tgg-auth'];
  if (!proxySecret || !authHeader || authHeader !== proxySecret) {
    console.warn('[confirm-onetime-checkout] Unauthorized request — invalid or missing X-TGG-Auth header');
    return res.status(401).json({ error: 'Unauthorized' });
  }

  const ip = (req.headers['x-forwarded-for'] || '').split(',')[0].trim()
    || req.socket?.remoteAddress
    || 'unknown';

  if (isRateLimited(ip)) {
    console.warn('[confirm-onetime-checkout] Rate limit exceeded for IP:', ip);
    res.setHeader('Retry-After', '60');
    return res.status(429).json({ error: 'Too many requests. Please wait a moment and try again.' });
  }

  let body;
  try {
    body = typeof req.body === 'string' ? JSON.parse(req.body) : req.body;
  } catch {
    return res.status(400).json({ error: 'Invalid JSON body' });
  }

  const { sessionId, userId } = body || {};
  if (typeof sessionId !== 'string' || !sessionId.trim()) {
    return res.status(400).json({ error: 'sessionId string is required' });
  }

  if (!process.env.SUPABASE_URL || !process.env.SUPABASE_SERVICE_ROLE_KEY) {
    console.error('[confirm-onetime-checkout] Missing Supabase configuration');
    return res.status(500).json({ error: 'Server configuration error' });
  }

  try {
    const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
    const url = `${process.env.SUPABASE_URL}/rest/v1/onetime_purchases?session_id=eq.${encodeURIComponent(sessionId)}&select=plan,pack,user_id`;
    const resp = await fetch(url, {
      headers: { apikey: key, Authorization: `Bearer ${key}` },
    });
    if (!resp.ok) {
      const detail = await resp.text().catch(() => '');
      console.error('[confirm-onetime-checkout] Supabase read failed:', resp.status, detail);
      return res.status(502).json({ error: 'Lookup failed' });
    }
    const rows = await resp.json().catch(() => []);
    const row  = Array.isArray(rows) ? rows[0] : null;

    if (!row) {
      // Not applied yet — the webhook may still be in flight. Not an error.
      return res.status(200).json({ status: 'pending' });
    }

    // If the caller tells us who they are, the row must belong to them. A
    // mismatch is treated the same as "not found yet" rather than leaking
    // that the session exists at all.
    if (userId && row.user_id !== userId) {
      console.warn('[confirm-onetime-checkout] sessionId/userId mismatch — withholding confirmation');
      return res.status(200).json({ status: 'pending' });
    }

    return res.status(200).json({ status: 'applied', plan: row.plan, pack: row.pack === true });
  } catch (e) {
    console.error('[confirm-onetime-checkout] error:', e?.message || 'error');
    return res.status(500).json({ error: 'Internal error' });
  }
}
