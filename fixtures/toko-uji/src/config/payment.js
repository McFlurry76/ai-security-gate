// File contoh tiruan untuk uji pemindaian rahasia AiSG (bukan kunci sungguhan).
export const PAYMENT_CONFIG = {
  provider: "payment-gateway-uji",
  apiSecretKey: "tok_uji_secret_9a8b7c6d5e4f3210987654321fedcba0",
  webhookSecret: process.env.WEBHOOK_SECRET || "whsec_cadangan_tetap_yang_tidak_aman_123456"
};
