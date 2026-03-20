require('dotenv').config();

const express = require('express');
const crypto = require('crypto');
const { generateLoremIpsum } = require('./lorem');

const app = express();
const PORT = process.env.PORT || 3000;

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------
const SHOP = process.env.SHOPIFY_SHOP;
const CLIENT_ID = process.env.SHOPIFY_CLIENT_ID;
const CLIENT_SECRET = process.env.SHOPIFY_CLIENT_SECRET;
const WEBHOOK_SECRET = process.env.SHOPIFY_WEBHOOK_SECRET;
const API_VERSION = process.env.SHOPIFY_API_VERSION || '2025-10';

if (!SHOP || !CLIENT_ID || !CLIENT_SECRET || !WEBHOOK_SECRET) {
  throw new Error(
    'Set SHOPIFY_SHOP, SHOPIFY_CLIENT_ID, SHOPIFY_CLIENT_SECRET, and SHOPIFY_WEBHOOK_SECRET in .env'
  );
}

// ---------------------------------------------------------------------------
// Middleware: capture raw body for HMAC verification on webhook routes
// ---------------------------------------------------------------------------
app.use(
  '/webhooks',
  express.raw({ type: 'application/json', limit: '1mb' }),
);

app.use(express.json());

// ---------------------------------------------------------------------------
// Client Credentials token management (auto-refreshes every 24h)
// ---------------------------------------------------------------------------
const TOKEN_REFRESH_BUFFER_MS = 60_000;
let token = null;
let tokenExpiresAt = 0;
let tokenPromise = null;

async function refreshToken() {
  console.log('🔑 Requesting new access token...');
  const response = await fetch(
    `https://${SHOP}.myshopify.com/admin/oauth/access_token`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'client_credentials',
        client_id: CLIENT_ID,
        client_secret: CLIENT_SECRET,
      }),
    }
  );

  if (!response.ok) {
    const errorBody = await response.text();
    throw new Error(`Token request failed (${response.status}): ${errorBody}`);
  }

  const { access_token, expires_in } = await response.json();
  token = access_token;
  tokenExpiresAt = Date.now() + expires_in * 1000;
  console.log(`✅ Access token obtained (expires in ${Math.round(expires_in / 3600)}h)`);
  return token;
}

async function getToken() {
  if (token && Date.now() < tokenExpiresAt - TOKEN_REFRESH_BUFFER_MS) return token;
  if (!tokenPromise) {
    tokenPromise = refreshToken().finally(() => { tokenPromise = null; });
  }
  return tokenPromise;
}

// ---------------------------------------------------------------------------
// HMAC verification helper for webhooks
// ---------------------------------------------------------------------------
function verifyShopifyHmac(rawBody, hmacHeader) {
  if (!hmacHeader) return false;

  const hash = crypto
    .createHmac('sha256', WEBHOOK_SECRET)
    .update(rawBody)
    .digest('base64');

  const hashBuf = Buffer.from(hash);
  const hmacBuf = Buffer.from(hmacHeader);
  if (hashBuf.length !== hmacBuf.length) return false;

  return crypto.timingSafeEqual(hashBuf, hmacBuf);
}

// ---------------------------------------------------------------------------
// Webhook idempotency — track processed webhook IDs
// ---------------------------------------------------------------------------
const PROCESSED_WEBHOOKS_MAX = 10_000;
const processedWebhooks = new Set();

function isAlreadyProcessed(webhookId) {
  if (!webhookId) return false;
  if (processedWebhooks.has(webhookId)) return true;
  processedWebhooks.add(webhookId);
  // Evict oldest entries when the set gets too large
  if (processedWebhooks.size > PROCESSED_WEBHOOKS_MAX) {
    const first = processedWebhooks.values().next().value;
    processedWebhooks.delete(first);
  }
  return false;
}

// ---------------------------------------------------------------------------
// Save metafield to order via Shopify Admin REST API
// ---------------------------------------------------------------------------
async function saveMetafieldToOrder(orderId, loremText) {
  const accessToken = await getToken();
  const url = `https://${SHOP}.myshopify.com/admin/api/${API_VERSION}/orders/${orderId}/metafields.json`;

  const response = await fetch(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Shopify-Access-Token': accessToken,
    },
    body: JSON.stringify({
      metafield: {
        namespace: 'custom',
        key: 'lorem_ipsum',
        value: loremText,
        type: 'multi_line_text_field',
      },
    }),
  });

  if (!response.ok) {
    const errorBody = await response.text();
    throw new Error(`Shopify API error ${response.status}: ${errorBody}`);
  }

  return response.json();
}

// ---------------------------------------------------------------------------
// Process order asynchronously (after 200 response is sent)
// ---------------------------------------------------------------------------
async function processOrder(rawBody, webhookId) {
  const order = JSON.parse(rawBody.toString());
  const orderId = order.id;
  const orderName = order.name || `#${orderId}`;

  if (!Number.isInteger(orderId) || orderId <= 0) {
    console.error(`❌ Invalid order ID: ${orderId}`);
    return;
  }

  console.log(`📦 Processing order ${orderName} (ID: ${orderId}, webhook: ${webhookId || 'unknown'})`);

  const loremText = generateLoremIpsum();
  console.log(`📝 Generated Lorem ipsum (${loremText.length} chars)`);

  const result = await saveMetafieldToOrder(orderId, loremText);
  console.log(`✅ Metafield saved for order ${orderName}:`, result.metafield?.id);
}

// ---------------------------------------------------------------------------
// Webhook route: orders/create
// ---------------------------------------------------------------------------
app.post('/webhooks/orders/create', (req, res) => {
  // 1. Verify HMAC signature
  const hmac = req.get('X-Shopify-Hmac-Sha256');
  if (!verifyShopifyHmac(req.body, hmac)) {
    console.error('❌ HMAC verification failed');
    return res.status(401).send('Unauthorized');
  }

  // 2. Check for duplicate delivery
  const webhookId = req.get('X-Shopify-Webhook-Id');
  if (isAlreadyProcessed(webhookId)) {
    console.log(`⏭️  Skipping duplicate webhook ${webhookId}`);
    return res.status(200).send('OK');
  }

  // 3. Respond immediately, then process asynchronously
  res.status(200).send('OK');

  processOrder(req.body, webhookId).catch((error) => {
    console.error('❌ Error processing webhook:', error.message);
  });
});

// ---------------------------------------------------------------------------
// Health check
// ---------------------------------------------------------------------------
app.get('/', (_req, res) => {
  res.json({ status: 'ok' });
});

// ---------------------------------------------------------------------------
// Express error-handling middleware
// ---------------------------------------------------------------------------
app.use((err, _req, res, _next) => {
  console.error('Unhandled Express error:', err.message);
  res.status(500).send('Internal Server Error');
});

// ---------------------------------------------------------------------------
// Global error handlers
// ---------------------------------------------------------------------------
process.on('unhandledRejection', (reason) => {
  console.error('Unhandled promise rejection:', reason);
});

process.on('uncaughtException', (err) => {
  console.error('Uncaught exception:', err);
  process.exit(1);
});

// ---------------------------------------------------------------------------
// Start server
// ---------------------------------------------------------------------------
const server = app.listen(PORT, () => {
  console.log(`🚀 Webhook server listening on port ${PORT}`);
  console.log(`   POST /webhooks/orders/create  → Webhook endpoint`);
  console.log(`   GET  /                        → Health check`);

  getToken().catch((error) => {
    console.error('⚠️  Could not fetch initial token:', error.message);
    console.error('   The token will be requested when the first webhook arrives.');
  });
});

// ---------------------------------------------------------------------------
// Graceful shutdown
// ---------------------------------------------------------------------------
function shutdown(signal) {
  console.log(`\n${signal} received, shutting down gracefully...`);
  server.close(() => {
    console.log('Server closed.');
    process.exit(0);
  });
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
