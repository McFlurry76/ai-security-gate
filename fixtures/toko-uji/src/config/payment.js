// Sample fixture file for testing AiSG secret scanning (not real credentials).
export const PAYMENT_CONFIG = {
  provider: "sample-payment-gateway",
  apiSecretKey: "tok_uji_secret_9a8b7c6d5e4f3210987654321fedcba0",
  webhookSecret: process.env.WEBHOOK_SECRET || "whsec_hardcoded_insecure_fallback_123456"
};
