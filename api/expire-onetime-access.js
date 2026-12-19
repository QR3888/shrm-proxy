/**
 * The Grey Gym — SHRM Proxy
 * api/expire-onetime-access.js
 *
 * LOCAL COPY ONLY — not committed, pushed, or deployed by this change. Angelo
 * reviews and pushes shrm-proxy changes himself.
 *
 * Subscription-based premium stays in sync automatically: Stripe sends
 * customer.subscription.updated / .deleted and stripe-webhook.js flips
 * subscription_status to 'expired' when that happens. A one-time purchase has
 * no Stripe subscription behind it, so nothing would otherwise ever expire a
 * 1 Month / 3 Months row once its stored end date passes. This scheduled job
 * is that missing piece — see vercel.json for the daily schedule.
 *
 * Lifetime rows are never touched here: their subscription_period_end is
 * always null, so the filter below never matches them.
 *
 * Protected by CRON_SECRET: Vercel Cron calls this with
 * `Authorization: Bearer <CRON_SECRET>`; any other caller is rejected.
 */

export default async function handler(req, res) {
  const expected = process.env.CRON_SECRET;
  const got = (req.headers['authorization'] || '').replace(/^Bearer\s+/i, '');
  if (!expected || got !== expected) {
    console.warn('[expire-onetime-access] Unauthorized invocation');
    return res.status(401).json({ error: 'Unauthorized' });
  }

  if (!process.env.SUPABASE_URL || !process.env.SUPABASE_SERVICE_ROLE_KEY) {
    console.error('[expire-onetime-access] Missing Supabase configuration');
    return res.status(500).json({ error: 'Server configuration error' });
  }

  const key   = process.env.SUPABASE_SERVICE_ROLE_KEY;
  const nowIso = new Date().toISOString();

  // Only rows with: premium status, no Stripe subscription (one-time
  // purchases), a real (non-null) stored end date, and that date in the past.
  const filter =
    'subscription_status=eq.premium' +
    '&stripe_subscription_id=is.null' +
    '&subscription_period_end=not.is.null' +
    `&subscription_period_end=lt.${encodeURIComponent(nowIso)}`;

  try {
    const resp = await fetch(`${process.env.SUPABASE_URL}/rest/v1/users?${filter}`, {
      method: 'PATCH',
      headers: {
        apikey:         key,
        Authorization:  `Bearer ${key}`,
        'Content-Type': 'application/json',
        Prefer:         'return=representation',
      },
      body: JSON.stringify({ subscription_status: 'expired' }),
    });

    if (!resp.ok) {
      const detail = await resp.text().catch(() => '');
      console.error('[expire-onetime-access] Supabase PATCH failed:', resp.status, detail);
      return res.status(502).json({ error: 'Expiry update failed' });
    }

    const rows = await resp.json().catch(() => []);
    const count = Array.isArray(rows) ? rows.length : 0;
    console.log('[expire-onetime-access] expired', count, 'account(s)');
    return res.status(200).json({ expired: count });
  } catch (e) {
    console.error('[expire-onetime-access] error:', e?.message || 'error');
    return res.status(500).json({ error: 'Internal error' });
  }
}
