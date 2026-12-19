/**
 * The Grey Gym — SHRM Proxy
 * api/stripe-webhook.js
 *
 * Receives Stripe webhook events and updates the user's subscription state in
 * Supabase. This is the ONLY thing that grants or revokes premium access.
 *
 * Security model (different from the other endpoints on purpose):
 *   - NO X-TGG-Auth header (Stripe cannot send it).
 *   - NO CORS allowlist (this is server-to-server, not browser traffic).
 *   - The ONLY trust check is Stripe's signature, verified against
 *     STRIPE_WEBHOOK_SECRET over the RAW request body.
 *
 * All secrets (STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET, SUPABASE_URL,
 * SUPABASE_SERVICE_ROLE_KEY, SYSTEME_IO_API_KEY) come from environment
 * variables only and are never logged or returned. We log only the event type
 * and the outcome.
 */

import Stripe from 'stripe';

// Disable Vercel's automatic body parsing so we can read the raw bytes that
// Stripe signed. Signature verification fails on a re-serialized JSON body.
export const config = {
  api: { bodyParser: false },
};

// ── Raw body reader ───────────────────────────────────────────────────────────
async function readRawBody(req) {
  const chunks = [];
  for await (const chunk of req) {
    chunks.push(typeof chunk === 'string' ? Buffer.from(chunk) : chunk);
  }
  return Buffer.concat(chunks);
}

// ── Supabase REST helper (service role, server-side only) ─────────────────────
// PATCHes the users table by the given PostgREST filter and returns the number
// of rows updated. Uses return=representation so we can tell if a row matched.
async function supabasePatchUsers(filter, patch) {
  const url = `${process.env.SUPABASE_URL}/rest/v1/users?${filter}`;
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
  const resp = await fetch(url, {
    method: 'PATCH',
    headers: {
      'apikey':        key,
      'Authorization': `Bearer ${key}`,
      'Content-Type':  'application/json',
      'Prefer':        'return=representation',
    },
    body: JSON.stringify(patch),
  });
  if (!resp.ok) {
    // Log status and the Supabase error body (never the key); throw so the
    // caller returns 500 and Stripe retries.
    const detail = await resp.text().catch(() => '');
    console.error('[webhook] Supabase PATCH failed with status:', resp.status, 'filter:', filter, 'body:', detail);
    throw new Error('Supabase write failed');
  }
  const rows = await resp.json().catch(() => []);
  return Array.isArray(rows) ? rows.length : 0;
}

// Patches the user matched by an invoice's subscription id, falling back to its
// customer id. Returns the number of rows updated (0 means no user matched,
// which is logged but never treated as an error — see the handlers below).
async function patchByCustomerOrSub(obj, patch) {
  const subId = typeof obj?.subscription === 'string' ? obj.subscription : obj?.subscription?.id;
  if (subId) {
    const n = await supabasePatchUsers(`stripe_subscription_id=eq.${encodeURIComponent(subId)}`, patch);
    if (n > 0) return n;
  }
  if (obj?.customer) {
    return await supabasePatchUsers(`stripe_customer_id=eq.${encodeURIComponent(obj.customer)}`, patch);
  }
  return 0;
}

// Records when paid access first began, once and only once.
//
// The filter carries `paid_started_at=is.null`, so PostgREST updates the row
// only while the column is still empty. A repeat purchase, a resent webhook or
// a plan change can therefore never overwrite the original date. Fire-and-
// forget: this value is only used for email timing, so a failure here must
// never fail the payment.
async function recordPaidStart(userId, startedAtIso) {
  try {
    if (!startedAtIso) {
      console.warn('[webhook] no paid start timestamp available — skipping paid_started_at');
      return;
    }
    const n = await supabasePatchUsers(
      `id=eq.${encodeURIComponent(userId)}&paid_started_at=is.null`,
      { paid_started_at: startedAtIso }
    );
    console.log('[webhook] paid_started_at', n > 0 ? 'recorded: ' + startedAtIso : 'already set — left unchanged');
  } catch (e) {
    console.error('[webhook] paid_started_at write failed (payment unaffected):', e?.message || 'error');
  }
}

// ── Systeme.io paid tagging ───────────────────────────────────────────────────
// Applies the matching "SHRM App - Paid <Plan>" tag to the customer's contact.
// Tags are resolved by NAME at runtime, so renaming or recreating a tag in
// Systeme.io does not require a code change here.
//
// This is deliberately fire-and-forget: every failure is logged and swallowed,
// never thrown. A Systeme.io outage must never fail the webhook, because a 500
// makes Stripe retry the whole purchase event and can leave a paying customer
// without access (as happened on 22 Sep 2026).
const SYSTEME_API_URL = 'https://api.systeme.io/api';

// All three plans share one tag. Rule 1 fires on it to unsubscribe the customer
// from the trial campaign and send the paid welcome. The plan itself is segmented
// from the paid_plan custom field, written twice daily by systeme-paid-sync.
const PAID_TAG_NAMES = {
  monthly:   'SHRM App - Paid',
  quarterly: 'SHRM App - Paid',
  annual:    'SHRM App - Paid',
};

async function systemeRequest(path, options = {}) {
  const resp = await fetch(`${SYSTEME_API_URL}${path}`, {
    ...options,
    headers: {
      'X-API-Key':    process.env.SYSTEME_IO_API_KEY,
      'Content-Type': 'application/json',
      ...(options.headers || {}),
    },
  });
  const text = await resp.text();
  if (!resp.ok) throw new Error(`Systeme.io ${resp.status}: ${text.slice(0, 200)}`);
  if (!text) return null;
  try { return JSON.parse(text); } catch { return text; }
}

async function applyPaidTag(email, plan) {
  try {
    if (!process.env.SYSTEME_IO_API_KEY) {
      console.warn('[webhook] SYSTEME_IO_API_KEY not configured — skipping paid tag');
      return;
    }
    const tagName = PAID_TAG_NAMES[plan];
    if (!tagName) {
      console.warn('[webhook] no paid tag mapped for plan:', plan);
      return;
    }
    if (!email) {
      console.warn('[webhook] no email on the checkout session — skipping paid tag');
      return;
    }

    // Resolve the tag id by name.
    const tags = await systemeRequest('/tags');
    const list = Array.isArray(tags?.items) ? tags.items : (Array.isArray(tags) ? tags : []);
    const tag  = list.find(t => String(t?.name).trim().toLowerCase() === tagName.toLowerCase());
    if (!tag?.id) {
      console.warn('[webhook] paid tag not found in Systeme.io:', tagName);
      return;
    }

    // Find the contact by email.
    const contacts  = await systemeRequest(`/contacts?email=${encodeURIComponent(email.trim().toLowerCase())}`);
    const contactId = contacts?.items?.[0]?.id;
    if (!contactId) {
      console.warn('[webhook] no Systeme.io contact found for this purchase — paid tag not applied');
      return;
    }

    await systemeRequest(`/contacts/${contactId}/tags`, {
      method: 'POST',
      body: JSON.stringify({ tagId: tag.id }),
    });
    console.log('[webhook] paid tag applied:', tagName);
  } catch (e) {
    // Never rethrow — tagging must not affect the payment outcome.
    console.error('[webhook] paid tagging failed (payment unaffected):', e?.message || 'error');
  }
}

const toIso = (unixSeconds) =>
  (typeof unixSeconds === 'number' ? new Date(unixSeconds * 1000).toISOString() : null);

// Returns the subscription's current period end as an ISO timestamp, or null.
// Recent Stripe API versions moved current_period_end off the subscription root
// onto each subscription item, so we check the item first, then the root.
function subPeriodEndIso(sub) {
  if (!sub) return null;
  const itemEnd = sub.items?.data?.[0]?.current_period_end;
  return toIso(typeof itemEnd === 'number' ? itemEnd : sub.current_period_end);
}

// Returns true if the subscription is scheduled to cancel at period end.
// Stripe deprecated cancel_at_period_end: a Customer Portal "cancel at period
// end" is now expressed via cancel_at (a future timestamp) while the legacy
// boolean stays false. Read cancel_at first, then fall back to the legacy flag
// (same defensive pattern as subPeriodEndIso). Clicking "Don't cancel" sets
// cancel_at back to null, so this correctly returns false again.
function subCancelAtPeriodEnd(sub) {
  if (!sub) return false;
  return sub.cancel_at != null || sub.cancel_at_period_end === true;
}

// Derives the plan from the first subscription item's recurring billing interval
// (same defensive item-first pattern as above). Never hardcode price IDs: those
// differ between test and live mode, but the interval is identical in both. A
// 'year' interval is annual, 'month' is monthly; anything else (missing,
// unrecognised, or empty items) returns null so the caller can skip the write.
function subPlan(sub) {
  const recurring = sub?.items?.data?.[0]?.price?.recurring;
  const interval  = recurring?.interval;
  const count     = recurring?.interval_count;
  if (interval === 'year')  return 'annual';
  if (interval === 'month' && count === 3) return 'quarterly';
  if (interval === 'month') return 'monthly';
  return null;
}

const ACTIVE_STATUSES   = new Set(['active', 'trialing']);
const INACTIVE_STATUSES = new Set(['canceled', 'unpaid', 'incomplete_expired']);

// ── One-time tier purchases (1 Month / 3 Months / Lifetime) ───────────────────
// Added alongside the existing subscription handling above, which this section
// never touches. A one-time purchase is a Checkout Session in `payment` mode
// (as opposed to the `subscription` mode the handler above has always assumed),
// so every branch below is reached only via that mode check in the
// checkout.session.completed case further down.

// Mirrors ONE_TIME_TIERS_TEST_EMAILS in app.js. Keep both lists in sync if the
// test account ever changes — this is the server-side copy that actually gates
// which test-mode purchases are allowed to touch real user data.
const ONE_TIME_TEST_ALLOWLIST = ['angelogonsalves+tggtest@hotmail.com'];

const ONE_TIME_PLAN_MONTHS = { '1_month': 1, '3_months': 3 }; // 'lifetime' has no end date
const ONE_TIME_VALID_PLANS = new Set(['1_month', '3_months', 'lifetime']);

function _onetimeBuyerEmail(session) {
  return (session?.customer_details?.email || session?.customer_email || '').trim().toLowerCase();
}

// Verifies the raw body against whichever signing secret matches — live first,
// then test. A live event only ever verifies against the live secret and vice
// versa, so trying both is safe: at most one can succeed for a given payload.
function _verifyStripeEvent(stripe, rawBody, sig, liveSecret, testSecret) {
  let lastErr = null;
  if (liveSecret) {
    try { return stripe.webhooks.constructEvent(rawBody, sig, liveSecret); }
    catch (e) { lastErr = e; }
  }
  if (testSecret) {
    try { return stripe.webhooks.constructEvent(rawBody, sig, testSecret); }
    catch (e) { lastErr = e; }
  }
  throw lastErr || new Error('No webhook secret configured');
}

// Adds N months to a date, clamping the day so e.g. 31 Jan + 1 month lands on
// 28/29 Feb instead of rolling over into March. All arithmetic in UTC so the
// stored timestamp never depends on the server's local timezone.
function _addMonthsClamped(date, months) {
  const d = new Date(date.getTime());
  const targetIndex = d.getUTCMonth() + months;
  const targetYear   = d.getUTCFullYear() + Math.floor(targetIndex / 12);
  const targetMonth  = ((targetIndex % 12) + 12) % 12;
  const daysInTarget = new Date(Date.UTC(targetYear, targetMonth + 1, 0)).getUTCDate();
  const day = Math.min(d.getUTCDate(), daysInTarget);
  return new Date(Date.UTC(targetYear, targetMonth, day, d.getUTCHours(), d.getUTCMinutes(), d.getUTCSeconds()));
}

// Reads the current row for a one-time purchase so premium time can be added
// to whatever the buyer already has, instead of resetting it.
async function supabaseGetUserOnce(userId, columns) {
  const url = `${process.env.SUPABASE_URL}/rest/v1/users?id=eq.${encodeURIComponent(userId)}&select=${encodeURIComponent(columns)}`;
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
  const resp = await fetch(url, { headers: { apikey: key, Authorization: `Bearer ${key}` } });
  if (!resp.ok) {
    const detail = await resp.text().catch(() => '');
    console.error('[webhook] Supabase GET failed with status:', resp.status, 'detail:', detail);
    throw new Error('Supabase read failed');
  }
  const rows = await resp.json().catch(() => []);
  return Array.isArray(rows) ? (rows[0] || null) : null;
}

// Idempotency ledger: one row per applied Checkout Session, keyed by a unique
// session_id. Stripe can resend the same event on retry, so a 409 here means
// "already applied" — not an error — and the caller skips granting again. Any
// other failure throws so the caller 500s and Stripe retries the whole event.
async function recordOnetimePurchaseOnce(session, plan, packApplied, isTestEvent) {
  const url = `${process.env.SUPABASE_URL}/rest/v1/onetime_purchases`;
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
  const resp = await fetch(url, {
    method: 'POST',
    headers: {
      apikey:          key,
      Authorization:   `Bearer ${key}`,
      'Content-Type':  'application/json',
      Prefer:          'return=minimal',
    },
    body: JSON.stringify({
      session_id:   session.id,
      user_id:      session.metadata?.userId || session.client_reference_id || null,
      plan,
      pack:         packApplied,
      livemode:     !isTestEvent,
      amount_total: typeof session.amount_total === 'number' ? session.amount_total : null,
    }),
  });
  if (resp.status === 409) return false; // unique violation on session_id — already processed
  if (!resp.ok) {
    const detail = await resp.text().catch(() => '');
    console.error('[webhook] onetime_purchases insert failed:', resp.status, detail);
    throw new Error('Supabase write failed');
  }
  return true;
}

// Grants (or extends) access for a one-time 1 Month / 3 Months / Lifetime
// purchase. Only ever reached for Checkout Sessions in `payment` mode — the
// subscription handling above is completely untouched by this function.
async function handleOnetimeCheckoutCompleted(res, session, isTestEvent) {
  const userId = session.metadata?.userId || session.client_reference_id || null;
  const plan   = session.metadata?.plan   || null;

  if (!userId || !ONE_TIME_VALID_PLANS.has(plan)) {
    console.warn('[webhook] one-time checkout.session.completed: missing/unrecognised userId or plan — ignoring. plan=' + plan);
    return res.status(200).json({ received: true });
  }
  if (session.payment_status !== 'paid') {
    console.warn('[webhook] one-time checkout.session.completed: payment_status is', session.payment_status, '— ignoring');
    return res.status(200).json({ received: true });
  }

  // 'pack' is the simple name; 'pack_added' is what create-onetime-checkout-
  // session.js actually writes today — accept either so the two files can
  // never silently drift out of sync. Lifetime always counts as including the
  // pack, regardless of what the session says.
  const packAdded   = session.metadata?.pack === 'true' || session.metadata?.pack_added === 'true';
  const packApplied = packAdded || plan === 'lifetime';

  let fresh;
  try {
    fresh = await recordOnetimePurchaseOnce(session, plan, packApplied, isTestEvent);
  } catch (e) {
    throw e; // let the outer handler 500 so Stripe retries
  }
  if (!fresh) {
    console.log('[webhook] one-time checkout.session.completed: session', session.id, 'already applied — skipping');
    return res.status(200).json({ received: true });
  }

  const purchaseDate = new Date(toIso(session.created) || Date.now());

  const current = await supabaseGetUserOnce(
    userId,
    'subscription_status,subscription_period_end,coach_tgg_until,success_pack_purchased,stripe_subscription_id'
  );
  if (!current) {
    console.warn('[webhook] one-time checkout.session.completed: no user row for userId', userId);
    return res.status(200).json({ received: true });
  }

  const patch = {
    subscription_status:               'premium',
    subscription_plan:                 plan,
    subscription_cancel_at_period_end: false,
    payment_issue:                     false,
  };

  if (plan === 'lifetime') {
    // No end date — ever. Coach TGG is the one part of Lifetime that is
    // time-boxed, tracked separately so it can lapse without touching the
    // premium access itself.
    patch.subscription_period_end = null;
    const coachBase = (current.coach_tgg_until && new Date(current.coach_tgg_until) > purchaseDate)
      ? new Date(current.coach_tgg_until)
      : purchaseDate;
    patch.coach_tgg_until = _addMonthsClamped(coachBase, 12).toISOString();
  } else {
    // Stack onto whatever time is left, rather than resetting it.
    const existingEnd = current.subscription_period_end ? new Date(current.subscription_period_end) : null;
    const base = (existingEnd && existingEnd > purchaseDate) ? existingEnd : purchaseDate;
    patch.subscription_period_end = _addMonthsClamped(base, ONE_TIME_PLAN_MONTHS[plan]).toISOString();
    // Coach TGG end date is a Lifetime-only concept — never set or cleared here.
  }

  if (packApplied && current.success_pack_purchased !== true) {
    patch.success_pack_purchased = true;
  }
  if (session.customer) patch.stripe_customer_id = session.customer;

  const updated = await supabasePatchUsers(`id=eq.${encodeURIComponent(userId)}`, patch);
  if (updated === 0) {
    console.warn('[webhook] one-time checkout.session.completed: patch matched no row for userId', userId);
    return res.status(200).json({ received: true });
  }

  console.log(
    '[webhook] one-time checkout.session.completed: granted', plan,
    packApplied ? '+ pack' : '(no pack)',
    isTestEvent ? '(test mode)' : '(live)'
  );
  return res.status(200).json({ received: true });
}

// ── Handler ───────────────────────────────────────────────────────────────────
export default async function handler(req, res) {
  // Method guard — Stripe only ever POSTs.
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return res.status(405).json({ error: 'Method not allowed' });
  }

  // Required configuration (never hardcoded). STRIPE_TEST_WEBHOOK_SECRET is
  // intentionally NOT required here — until it's configured, test-mode events
  // simply fail signature verification below and are harmlessly rejected.
  const secretKey         = process.env.STRIPE_SECRET_KEY;
  const webhookSecret     = process.env.STRIPE_WEBHOOK_SECRET;
  const testWebhookSecret = process.env.STRIPE_TEST_WEBHOOK_SECRET || null;
  if (!secretKey || !webhookSecret || !process.env.SUPABASE_URL || !process.env.SUPABASE_SERVICE_ROLE_KEY) {
    console.error('[webhook] Missing required environment configuration');
    return res.status(500).json({ error: 'Server configuration error' });
  }

  const stripe = new Stripe(secretKey);

  // ── Signature verification over the RAW body ───────────────────────────────
  let event;
  try {
    const rawBody = await readRawBody(req);
    const sig     = req.headers['stripe-signature'];
    event = _verifyStripeEvent(stripe, rawBody, sig, webhookSecret, testWebhookSecret);
  } catch (err) {
    // Never trust an unverified webhook.
    console.warn('[webhook] Signature verification failed:', err?.message || 'error');
    return res.status(400).json({ error: 'Invalid signature' });
  }

  // ── Test-mode traffic is only ever allowed through for an allow-listed
  //    one-time test purchase. Everything else test-mode is acknowledged and
  //    dropped here so it can never touch real user data or retry forever.
  if (event.livemode === false) {
    const _obj = event.data?.object;
    const qualifies = event.type === 'checkout.session.completed'
      && _obj?.mode === 'payment'
      && ONE_TIME_TEST_ALLOWLIST.includes(_onetimeBuyerEmail(_obj));
    if (!qualifies) {
      console.log('[webhook] Test-mode event ignored:', event.type, '— not an allow-listed one-time test purchase');
      return res.status(200).json({ received: true });
    }
  }

  // ── Event handling ─────────────────────────────────────────────────────────
  try {
    switch (event.type) {

      // ── User has paid: grant premium ───────────────────────────────────────
      case 'checkout.session.completed': {
        const session = event.data.object;

        // One-time 1 Month / 3 Months / Lifetime purchase — separate handling,
        // the existing subscription flow below is completely untouched by it.
        if (session.mode === 'payment') {
          return await handleOnetimeCheckoutCompleted(res, session, event.livemode === false);
        }

        const userId  = session.metadata?.userId || session.client_reference_id;
        const plan    = session.metadata?.plan || null;

        if (!userId) {
          console.warn('[webhook] checkout.session.completed with no userId — ignoring');
          return res.status(200).json({ received: true });
        }

        // The session only references the subscription by id, so retrieve the
        // full object to read its current period end and its created date. If
        // this fails both stay null and we still grant premium below.
        let periodEnd    = null;
        let paidStartIso = null;
        if (session.subscription) {
          try {
            const sub = await stripe.subscriptions.retrieve(session.subscription);
            periodEnd    = subPeriodEndIso(sub);
            paidStartIso = toIso(sub.created);
          } catch (e) {
            console.warn('[webhook] could not retrieve subscription for period end:', e?.message || 'error');
          }
        }
        // Fall back to the checkout session's own created date if the
        // subscription could not be read.
        if (!paidStartIso) paidStartIso = toIso(session.created);

        const updated = await supabasePatchUsers(`id=eq.${encodeURIComponent(userId)}`, {
          subscription_status:               'premium',
          stripe_customer_id:                session.customer || null,
          stripe_subscription_id:            session.subscription || null,
          subscription_plan:                 plan,
          subscription_period_end:           periodEnd,
          subscription_cancel_at_period_end: false,
          payment_issue:                     false,
        });

        if (updated === 0) {
          // Do not grant premium to a user we cannot identify; stop retries.
          console.warn('[webhook] checkout.session.completed: no user row matched userId');
          return res.status(200).json({ received: true });
        }
        console.log('[webhook] checkout.session.completed: premium granted');

        // Record when paid access began, once only. Never overwrites.
        await recordPaidStart(userId, paidStartIso);

        // Apply the paid tag in Systeme.io. Awaited so it completes before the
        // function is frozen, but it can never throw — see applyPaidTag.
        const email = session.customer_details?.email || session.customer_email || null;
        await applyPaidTag(email, plan);

        return res.status(200).json({ received: true });
      }

      // ── Subscription changed: sync period end / cancel flag / status ────────
      case 'customer.subscription.updated': {
        const sub   = event.data.object;
        const patch = {
          subscription_period_end:           subPeriodEndIso(sub),
          subscription_cancel_at_period_end: subCancelAtPeriodEnd(sub),
        };
        if (INACTIVE_STATUSES.has(sub.status))    patch.subscription_status = 'expired';
        else if (ACTIVE_STATUSES.has(sub.status)) patch.subscription_status = 'premium';
        // Other statuses (e.g. past_due) leave subscription_status unchanged —
        // access is only revoked on real cancellation/deletion.

        // Plan can change through the portal (e.g. annual to monthly). Only write
        // it when we can positively derive it, so an unexpected payload never
        // wipes a correct existing plan to null.
        const _plan = subPlan(sub);
        if (_plan) patch.subscription_plan = _plan;

        let updated = await supabasePatchUsers(`stripe_subscription_id=eq.${encodeURIComponent(sub.id)}`, patch);
        if (updated === 0 && sub.customer) {
          updated = await supabasePatchUsers(`stripe_customer_id=eq.${encodeURIComponent(sub.customer)}`, patch);
        }
        if (updated === 0) {
          console.warn('[webhook] customer.subscription.updated: no user row matched');
          return res.status(200).json({ received: true });
        }
        console.log('[webhook] customer.subscription.updated: synced,', 'status=' + sub.status + ', cancelAtPeriodEnd=' + patch.subscription_cancel_at_period_end + ', plan=' + _plan);
        return res.status(200).json({ received: true });
      }

      // ── Subscription ended: revoke access ──────────────────────────────────
      case 'customer.subscription.deleted': {
        const sub   = event.data.object;
        const patch = {
          subscription_status:               'expired',
          subscription_cancel_at_period_end: false,
        };
        let updated = await supabasePatchUsers(`stripe_subscription_id=eq.${encodeURIComponent(sub.id)}`, patch);
        if (updated === 0 && sub.customer) {
          updated = await supabasePatchUsers(`stripe_customer_id=eq.${encodeURIComponent(sub.customer)}`, patch);
        }
        if (updated === 0) {
          console.warn('[webhook] customer.subscription.deleted: no user row matched');
          return res.status(200).json({ received: true });
        }
        console.log('[webhook] customer.subscription.deleted: access revoked');
        return res.status(200).json({ received: true });
      }

      // ── Payment failed: flag for email exclusion, do NOT revoke access ─────
      // Stripe keeps retrying billing, so app access is deliberately retained.
      // payment_issue only excludes the customer from paid marketing emails.
      case 'invoice.payment_failed': {
        const inv = event.data.object;
        const updated = await patchByCustomerOrSub(inv, { payment_issue: true });
        console.warn('[webhook] invoice.payment_failed — access retained, payment_issue set;', 'rowsMatched=' + updated);
        return res.status(200).json({ received: true });
      }

      // ── Payment recovered: clear the flag ──────────────────────────────────
      case 'invoice.payment_succeeded': {
        const inv = event.data.object;
        const updated = await patchByCustomerOrSub(inv, { payment_issue: false });
        console.log('[webhook] invoice.payment_succeeded — payment_issue cleared;', 'rowsMatched=' + updated);
        return res.status(200).json({ received: true });
      }

      // ── Refund: flag for email exclusion, do NOT revoke access ─────────────
      // Access decisions stay with the subscription events. A refunded customer
      // must not receive paid marketing email.
      case 'charge.refunded': {
        const charge  = event.data.object;
        const updated = charge.customer
          ? await supabasePatchUsers(`stripe_customer_id=eq.${encodeURIComponent(charge.customer)}`, { payment_issue: true })
          : 0;
        console.warn('[webhook] charge.refunded — payment_issue set;', 'rowsMatched=' + updated);
        return res.status(200).json({ received: true });
      }

      // ── Everything else: acknowledge so Stripe does not retry ──────────────
      default: {
        console.log('[webhook] Ignoring event type:', event.type);
        return res.status(200).json({ received: true });
      }
    }
  } catch (err) {
    // A database (or other) failure: log and 500 so Stripe retries the event.
    console.error('[webhook] Handler error for', event.type + ':', err?.message || 'error');
    return res.status(500).json({ error: 'Webhook handler failed' });
  }
}
