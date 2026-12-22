/**
 * The Grey Gym — SHRM Proxy
 * api/create-onetime-checkout-session.js
 *
 * Creates a Stripe Checkout Session for a ONE-TIME (non-subscription) purchase
 * on behalf of the TGG app — two plans: Practice Pro ($99, 180 days access)
 * and All-Access Study System ($149, 365 days access, includes the Full SHRM
 * Exam Success Pack). Replaces the earlier 1 Month / 3 Months / Lifetime +
 * pack-add-on lineup — there is no pack add-on any more, each plan is one
 * single-item Checkout Session.
 *
 * TEST MODE ONLY. This endpoint always uses STRIPE_TEST_SECRET_KEY, a separate
 * environment variable from STRIPE_SECRET_KEY (which stays live-only and is
 * used exclusively by api/create-checkout-session.js for the existing
 * subscription checkout). This file never reads STRIPE_SECRET_KEY, so it can
 * never create a live charge, no matter what the caller sends.
 *
 * This is a NEW, separate endpoint — api/create-checkout-session.js (the
 * subscription flow), api/stripe-webhook.js, and all subscription prices are
 * untouched by this file.
 *
 * Mirrors api/create-checkout-session.js for structure, env reading, CORS,
 * shared-secret auth, rate limiting, and non-leaking error handling.
 *
 * Security measures (same as api/create-checkout-session.js):
 *   1. Secret key from environment only — never logged, never sent to client
 *   2. Origin restriction — only accepts requests from the TGG app domain
 *   3. Shared secret header (X-TGG-Auth) — must match TGG_PROXY_SECRET env var
 *   4. In-memory rate limiting — max 10 requests per minute per IP address
 */

import Stripe from 'stripe';

// ── Constants ─────────────────────────────────────────────────────────────────

const ALLOWED_ORIGINS = new Set([
  'https://the-grey-gym-shrm-study-app.vercel.app',
  'https://shrm.thegreygym.com',
]);

// Stripe TEST-mode price IDs (sandbox "Thegreygym" account). One-time ("payment"
// mode), not subscriptions. Looked up from the test Product catalogue. These
// IDs only resolve in Stripe test mode and are meaningless (and harmless)
// against the live account.
const PLAN_PRICE_IDS = {
  practice_pro: 'price_1UpU8QHRbRG3VPj5SMeErxHA', // Practice Pro (6-Month Access) — $99
  all_access:   'price_1UpU8rHRbRG3VPj5JzqKJvAH', // All-Access Study System (12-Month Access + Pass Guarantee) — $149
};

const SUCCESS_URL = 'https://shrm.thegreygym.com/?checkout=success';
const CANCEL_URL  = 'https://shrm.thegreygym.com/?checkout=cancelled';

// Rate limit: 10 requests per IP per rolling 60-second window
const RATE_LIMIT_MAX    = 10;
const RATE_LIMIT_WINDOW = 60 * 1000; // ms

// ── In-memory rate limit store ────────────────────────────────────────────────
// Map<ip: string, timestamps: number[]>
const rateLimitStore = new Map();

/**
 * Returns true if the given IP has exceeded the rate limit.
 * Side-effect: prunes stale timestamps and records the current request.
 */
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

// ── CORS headers helper ───────────────────────────────────────────────────────
function setCorsHeaders(res, origin) {
  if (origin && ALLOWED_ORIGINS.has(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
  }
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-TGG-Auth');
  res.setHeader('Vary', 'Origin');
}

// ── Handler ───────────────────────────────────────────────────────────────────
export default async function handler(req, res) {
  // ── CORS preflight ─────────────────────────────────────────────────────────
  const origin = req.headers['origin'] || '';
  if (req.method === 'OPTIONS') {
    setCorsHeaders(res, origin);
    return res.status(204).end();
  }

  setCorsHeaders(res, origin);

  // ── Security 2: Origin check ───────────────────────────────────────────────
  if (!ALLOWED_ORIGINS.has(origin)) {
    console.warn('[onetime-checkout] Rejected request from origin:', origin || '(none)');
    return res.status(403).json({ error: 'Forbidden' });
  }

  // ── Method guard ───────────────────────────────────────────────────────────
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST, OPTIONS');
    return res.status(405).json({ error: 'Method not allowed' });
  }

  // ── Security 1: Check the TEST secret key is configured ────────────────────
  // Deliberately STRIPE_TEST_SECRET_KEY only — never STRIPE_SECRET_KEY (live).
  const secretKey = process.env.STRIPE_TEST_SECRET_KEY;
  if (!secretKey) {
    console.error('[onetime-checkout] STRIPE_TEST_SECRET_KEY environment variable is not set');
    return res.status(500).json({ error: 'Server configuration error' });
  }

  // ── Security 3: Shared secret header ──────────────────────────────────────
  const proxySecret = process.env.TGG_PROXY_SECRET;
  const authHeader  = req.headers['x-tgg-auth'];
  if (!proxySecret || !authHeader || authHeader !== proxySecret) {
    console.warn('[onetime-checkout] Unauthorized request — invalid or missing X-TGG-Auth header');
    return res.status(401).json({ error: 'Unauthorized' });
  }

  // ── Security 4: Rate limiting ──────────────────────────────────────────────
  const ip = (req.headers['x-forwarded-for'] || '').split(',')[0].trim()
    || req.socket?.remoteAddress
    || 'unknown';

  if (isRateLimited(ip)) {
    console.warn('[onetime-checkout] Rate limit exceeded for IP:', ip);
    res.setHeader('Retry-After', '60');
    return res.status(429).json({ error: 'Too many requests. Please wait a moment and try again.' });
  }

  // ── Parse and validate request body ───────────────────────────────────────
  let body;
  try {
    body = typeof req.body === 'string' ? JSON.parse(req.body) : req.body;
  } catch {
    return res.status(400).json({ error: 'Invalid JSON body' });
  }

  const { plan, userId, email } = body || {};

  const planPriceId = PLAN_PRICE_IDS[plan];
  if (!planPriceId) {
    return res.status(400).json({ error: 'plan must be "practice_pro" or "all_access"' });
  }
  if (typeof userId !== 'string' || !userId.trim()) {
    return res.status(400).json({ error: 'userId string is required' });
  }
  if (typeof email !== 'string' || !email.includes('@')) {
    return res.status(400).json({ error: 'A valid email is required' });
  }

  // One line item, no pack add-on — All-Access already includes the pack
  // (granted by grant_onetime_purchase() in the database, not by a second
  // Stripe line item).
  const lineItems = [{ price: planPriceId, quantity: 1 }];

  // ── Create the Stripe Checkout Session (payment mode — one-time, not a
  //    subscription) ──────────────────────────────────────────────────────────
  try {
    const stripe = new Stripe(secretKey);

    const session = await stripe.checkout.sessions.create({
      mode: 'payment',
      ui_mode: 'embedded_page',
      line_items: lineItems,
      customer_email: email,
      client_reference_id: userId, // unchanged — same convention as the subscription endpoint
      metadata: {
        userId,
        plan, // 'practice_pro' | 'all_access'
      },
      return_url: SUCCESS_URL + '&session_id={CHECKOUT_SESSION_ID}',
    });

    // Return only the client_secret — never the full session or anything sensitive
    return res.status(200).json({ clientSecret: session.client_secret });

  } catch (err) {
    // Log server-side only; never forward Stripe internals or the key to client
    console.error('[onetime-checkout] Stripe error creating session:', err?.message || err);
    return res.status(502).json({ error: 'Could not start checkout. Please try again.' });
  }
}
