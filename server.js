"use strict";

require("dotenv").config();

const crypto = require("crypto");
const express = require("express");
const Razorpay = require("razorpay");
const admin = require("firebase-admin");
const { getFirestore } = require("firebase-admin/firestore");

const PORT = Number(process.env.PORT || 8080);
const MS_PER_DAY = 86_400_000;
const SUB_ID_RE = /^sub_[A-Za-z0-9]{6,}$/;
const PAY_ID_RE = /^pay_[A-Za-z0-9]{6,}$/;
const HEX_SIG_RE = /^[a-f0-9]{64}$/i;

const PLAN_CONFIG = Object.freeze({
  monthly_21: Object.freeze({
    id: "monthly_21",
    durationDays: 30,
    totalCount: 120,
    envKey: "RAZORPAY_PLAN_MONTHLY",
    title: "Monthly",
  }),
  six_month_149: Object.freeze({
    id: "six_month_149",
    durationDays: 180,
    totalCount: 20,
    envKey: "RAZORPAY_PLAN_SIX_MONTH",
    title: "6 Months",
  }),
  yearly_299: Object.freeze({
    id: "yearly_299",
    durationDays: 365,
    totalCount: 10,
    envKey: "RAZORPAY_PLAN_YEARLY",
    title: "1 Year",
  }),
});

function requireEnv(name) {
  const val = (process.env[name] || "").trim();
  if (!val || val.includes("REPLACE_")) {
    throw new Error(`Missing required environment variable: ${name}`);
  }
  return val;
}

const RAZORPAY_KEY_ID = requireEnv("RAZORPAY_KEY_ID");
const RAZORPAY_KEY_SECRET = requireEnv("RAZORPAY_KEY_SECRET");
const RAZORPAY_WEBHOOK_SECRET = requireEnv("RAZORPAY_WEBHOOK_SECRET");

const razorpay = new Razorpay({
  key_id: RAZORPAY_KEY_ID,
  key_secret: RAZORPAY_KEY_SECRET,
});

const firebaseConfig = {};
const projectId = (process.env.FIREBASE_PROJECT_ID || "").trim();
if (projectId && !projectId.includes("REPLACE_")) {
  firebaseConfig.projectId = projectId;
}
const serviceAccountRaw = (process.env.FIREBASE_SERVICE_ACCOUNT_JSON || "").trim();
if (serviceAccountRaw && !serviceAccountRaw.includes("REPLACE_")) {
  let serviceAccount;
  try {
    serviceAccount = JSON.parse(serviceAccountRaw);
  } catch {
    throw new Error("FIREBASE_SERVICE_ACCOUNT_JSON must be valid JSON.");
  }
  if (typeof serviceAccount.private_key === "string") {
    serviceAccount.private_key = serviceAccount.private_key.replace(/\\n/g, "\n");
  }
  firebaseConfig.credential = admin.credential.cert(serviceAccount);
}
const firebaseApp = admin.apps.length
  ? admin.app()
  : admin.initializeApp(firebaseConfig);

const rawDbId = (process.env.FIREBASE_DATABASE_ID || "(default)").trim();
const db =
  rawDbId && rawDbId !== "(default)"
    ? getFirestore(firebaseApp, rawDbId)
    : getFirestore(firebaseApp);

function safeCompareHex(actualHex, expectedHex) {
  if (typeof actualHex !== "string" || typeof expectedHex !== "string") {
    return false;
  }
  if (!HEX_SIG_RE.test(actualHex) || !HEX_SIG_RE.test(expectedHex)) {
    return false;
  }
  const a = Buffer.from(actualHex.toLowerCase(), "hex");
  const b = Buffer.from(expectedHex.toLowerCase(), "hex");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function hmacSha256Hex(secret, payload) {
  return crypto.createHmac("sha256", secret).update(payload).digest("hex");
}

function normalizeEmail(email) {
  return typeof email === "string" ? email.trim().toLowerCase() : "";
}

function resolvePlanByRazorpayPlanId(razorpayPlanId) {
  if (!razorpayPlanId) return null;
  for (const plan of Object.values(PLAN_CONFIG)) {
    const envPlanId = (process.env[plan.envKey] || "").trim();
    if (envPlanId && envPlanId === razorpayPlanId) {
      return plan;
    }
  }
  return null;
}

function computeExpiryMs(subscription, plan, fallbackStartMs) {
  const currentEndSec = Number(subscription?.current_end || 0);
  if (Number.isFinite(currentEndSec) && currentEndSec > 0) {
    return currentEndSec * 1000;
  }
  return fallbackStartMs + plan.durationDays * MS_PER_DAY;
}

function membershipDocRef(email) {
  return db.collection("users").doc(email).collection("membership").doc("current");
}

async function requireAuth(req, res, next) {
  try {
    const header = req.headers.authorization || "";
    if (!header.startsWith("Bearer ")) {
      return res.status(401).json({ error: "Missing authorization token." });
    }
    const idToken = header.slice("Bearer ".length).trim();
    if (!idToken) {
      return res.status(401).json({ error: "Empty authorization token." });
    }
    const decoded = await admin.auth(firebaseApp).verifyIdToken(idToken);
    const email = normalizeEmail(decoded.email);
    if (!decoded.uid || !email || decoded.email_verified === false) {
      return res.status(403).json({ error: "Verified Google account email required." });
    }
    req.user = { uid: decoded.uid, email };
    return next();
  } catch (err) {
    console.warn("Auth token verification failed:", err.code || err.message);
    return res.status(401).json({ error: "Invalid or expired authentication token." });
  }
}

const app = express();
app.disable("x-powered-by");

/**
 * Webhook MUST read raw bytes BEFORE express.json() so HMAC-SHA256 signature
 * matches Razorpay's exact signed request body.
 */
app.post(
  "/webhook",
  express.raw({ type: "application/json", limit: "1mb" }),
  async (req, res) => {
    try {
      const signature = req.headers["x-razorpay-signature"];
      if (!Buffer.isBuffer(req.body) || req.body.length === 0) {
        return res.status(400).json({ error: "Missing raw webhook payload." });
      }
      const expected = hmacSha256Hex(RAZORPAY_WEBHOOK_SECRET, req.body);
      if (!safeCompareHex(String(signature || ""), expected)) {
        return res.status(401).json({ error: "Invalid webhook signature." });
      }

      let event;
      try {
        event = JSON.parse(req.body.toString("utf8"));
      } catch {
        return res.status(400).json({ error: "Malformed JSON payload." });
      }

      const eventType = String(event?.event || "");
      const subEntity = event?.payload?.subscription?.entity || null;
      const payEntity = event?.payload?.payment?.entity || null;
      const subscriptionId = String(subEntity?.id || "").trim();

      if (!SUB_ID_RE.test(subscriptionId)) {
        return res.status(200).json({ received: true, ignored: true });
      }

      const userEmail = normalizeEmail(subEntity?.notes?.userEmail);
      const userId = String(subEntity?.notes?.userId || "").trim();
      const notePlanId = String(subEntity?.notes?.planId || "").trim();
      const plan =
        PLAN_CONFIG[notePlanId] || resolvePlanByRazorpayPlanId(subEntity?.plan_id);

      if (!userEmail || !plan) {
        return res.status(200).json({ received: true, ignored: true });
      }

      const docRef = membershipDocRef(userEmail);
      const nowMs = Date.now();

      if (
        eventType === "subscription.activated" ||
        eventType === "subscription.charged"
      ) {
        const expiresAtMs = computeExpiryMs(subEntity, plan, nowMs);
        const startSec = Number(subEntity?.current_start || 0);
        const startedAtMs =
          Number.isFinite(startSec) && startSec > 0 ? startSec * 1000 : nowMs;
        const paymentId = String(payEntity?.id || "").trim();

        await db.runTransaction(async (tx) => {
          const snap = await tx.get(docRef);
          const existing = snap.exists ? snap.data() : {};
          tx.set(
            docRef,
            {
              userId: existing.userId || userId,
              trialStartedAtMs: Number(existing.trialStartedAtMs || 0),
              trialEndsAtMs: Number(existing.trialEndsAtMs || 0),
              activePlanId: plan.id,
              planStartedAtMs: startedAtMs,
              planExpiresAtMs: expiresAtMs,
              paymentProvider: "razorpay",
              razorpaySubscriptionId: subscriptionId,
              autoPayEnabled: true,
              lastTxnRef: paymentId || String(existing.lastTxnRef || ""),
              lastTxnStatus: eventType === "subscription.charged" ? "charged" : "active",
            },
            { merge: true }
          );
        });
      } else if (
        eventType === "subscription.cancelled" ||
        eventType === "subscription.completed" ||
        eventType === "subscription.halted"
      ) {
        const statusLabel = eventType.replace("subscription.", "");
        await db.runTransaction(async (tx) => {
          const snap = await tx.get(docRef);
          if (!snap.exists) return;
          const existing = snap.data() || {};
          if (
            existing.razorpaySubscriptionId &&
            existing.razorpaySubscriptionId !== subscriptionId
          ) {
            return;
          }
          tx.set(
            docRef,
            {
              autoPayEnabled: false,
              lastTxnStatus: statusLabel,
            },
            { merge: true }
          );
        });
      }

      return res.status(200).json({ received: true });
    } catch (err) {
      console.error("Webhook processing error:", err.message);
      return res.status(500).json({ error: "Webhook processing failed." });
    }
  }
);

app.use(express.json({ limit: "1mb" }));

app.get("/health", (_req, res) => {
  res.status(200).json({ ok: true });
});

app.post("/createSubscription", requireAuth, async (req, res) => {
  try {
    const planId = typeof req.body?.planId === "string" ? req.body.planId.trim() : "";
    const plan = PLAN_CONFIG[planId];
    if (!plan) {
      return res.status(400).json({ error: "Invalid membership plan selected." });
    }

    const razorpayPlanId = requireEnv(plan.envKey);
    const subscription = await razorpay.subscriptions.create({
      plan_id: razorpayPlanId,
      total_count: plan.totalCount,
      customer_notify: 1,
      notes: {
        userId: req.user.uid,
        userEmail: req.user.email,
        planId: plan.id,
      },
    });

    if (!subscription?.id || !SUB_ID_RE.test(subscription.id)) {
      return res.status(502).json({ error: "Failed to create Razorpay subscription." });
    }

    return res.status(200).json({
      subscriptionId: subscription.id,
      planId: plan.id,
    });
  } catch (err) {
    console.error("createSubscription failed:", err.message);
    return res.status(500).json({ error: "Could not create subscription right now." });
  }
});

app.post("/verifySubscription", requireAuth, async (req, res) => {
  try {
    const planId = typeof req.body?.planId === "string" ? req.body.planId.trim() : "";
    const paymentId =
      typeof req.body?.razorpay_payment_id === "string"
        ? req.body.razorpay_payment_id.trim()
        : "";
    const subscriptionId =
      typeof req.body?.razorpay_subscription_id === "string"
        ? req.body.razorpay_subscription_id.trim()
        : "";
    const signature =
      typeof req.body?.razorpay_signature === "string"
        ? req.body.razorpay_signature.trim()
        : "";

    const plan = PLAN_CONFIG[planId];
    if (!plan) {
      return res.status(400).json({ error: "Invalid plan ID." });
    }
    if (!PAY_ID_RE.test(paymentId) || !SUB_ID_RE.test(subscriptionId)) {
      return res.status(400).json({ error: "Invalid payment or subscription ID format." });
    }

    const expectedSignature = hmacSha256Hex(
      RAZORPAY_KEY_SECRET,
      `${paymentId}|${subscriptionId}`
    );
    if (!safeCompareHex(signature, expectedSignature)) {
      return res.status(400).json({
        verified: false,
        message: "Payment signature verification failed.",
      });
    }

    // Confirm ownership and authoritative state directly with Razorpay API.
    const subscription = await razorpay.subscriptions.fetch(subscriptionId);
    const ownerEmail = normalizeEmail(subscription?.notes?.userEmail);
    const ownerUid = String(subscription?.notes?.userId || "").trim();
    if (ownerEmail !== req.user.email || (ownerUid && ownerUid !== req.user.uid)) {
      return res.status(403).json({
        verified: false,
        message: "Subscription does not belong to this account.",
      });
    }

    const expectedPlanId = requireEnv(plan.envKey);
    if (subscription?.plan_id && subscription.plan_id !== expectedPlanId) {
      return res.status(400).json({
        verified: false,
        message: "Subscription plan mismatch.",
      });
    }

    const allowedStatuses = new Set(["authenticated", "active", "pending"]);
    if (!allowedStatuses.has(String(subscription?.status || "").toLowerCase())) {
      return res.status(400).json({
        verified: false,
        message: `Subscription is not active (${subscription?.status || "unknown"}).`,
      });
    }

    const nowMs = Date.now();
    const startSec = Number(subscription?.current_start || 0);
    const startedAtMs =
      Number.isFinite(startSec) && startSec > 0 ? startSec * 1000 : nowMs;
    const expiresAtMs = computeExpiryMs(subscription, plan, startedAtMs);

    const docRef = membershipDocRef(req.user.email);
    await db.runTransaction(async (tx) => {
      const snap = await tx.get(docRef);
      const existing = snap.exists ? snap.data() : {};
      tx.set(
        docRef,
        {
          userId: existing.userId || req.user.uid,
          trialStartedAtMs: Number(existing.trialStartedAtMs || 0),
          trialEndsAtMs: Number(existing.trialEndsAtMs || 0),
          activePlanId: plan.id,
          planStartedAtMs: startedAtMs,
          planExpiresAtMs: expiresAtMs,
          paymentProvider: "razorpay",
          razorpaySubscriptionId: subscriptionId,
          autoPayEnabled: true,
          lastTxnRef: paymentId,
          lastTxnStatus: "verified",
        },
        { merge: true }
      );
    });

    return res.status(200).json({
      verified: true,
      planId: plan.id,
      subscriptionId,
      status: String(subscription.status || "active"),
      message: `${plan.title} AutoPay verified! Full Zoya access unlocked.`,
    });
  } catch (err) {
    console.error("verifySubscription failed:", err.message);
    return res.status(500).json({
      verified: false,
      error: "Could not verify payment right now.",
    });
  }
});

app.post("/cancelSubscription", requireAuth, async (req, res) => {
  try {
    const docRef = membershipDocRef(req.user.email);
    const snap = await docRef.get();
    if (!snap.exists) {
      return res.status(404).json({
        cancelled: false,
        message: "No active subscription found.",
      });
    }
    const existing = snap.data() || {};
    const subscriptionId = String(existing.razorpaySubscriptionId || "").trim();
    if (!SUB_ID_RE.test(subscriptionId)) {
      return res.status(400).json({
        cancelled: false,
        message: "No AutoPay subscription is linked to this account.",
      });
    }

    const subscription = await razorpay.subscriptions.fetch(subscriptionId);
    const ownerEmail = normalizeEmail(subscription?.notes?.userEmail);
    if (ownerEmail && ownerEmail !== req.user.email) {
      return res.status(403).json({
        cancelled: false,
        message: "Subscription ownership mismatch.",
      });
    }

    // cancel_at_cycle_end = 1 lets the user keep access for the already-paid period.
    await razorpay.subscriptions.cancel(subscriptionId, true);

    await docRef.set(
      {
        autoPayEnabled: false,
        lastTxnStatus: "cancel_scheduled",
      },
      { merge: true }
    );

    return res.status(200).json({
      cancelled: true,
      message:
        "AutoPay cancelled. You can keep using Zoya until your current paid period ends.",
    });
  } catch (err) {
    console.error("cancelSubscription failed:", err.message);
    return res.status(500).json({
      cancelled: false,
      error: "Could not cancel AutoPay right now.",
    });
  }
});

app.listen(PORT, () => {
  console.log(`Zoya Razorpay backend listening on port ${PORT}`);
});
