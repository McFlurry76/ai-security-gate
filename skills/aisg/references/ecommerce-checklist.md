# E-Commerce, Cart, and Payment Security Checklist

Use this checklist whenever a project handles products, carts, coupons/discounts, orders, wallets, or payments.

## 1. Price and Transaction Integrity
- The server must recalculate unit prices, discounts, shipping, taxes, and order totals from authoritative database records.
- Ignore or reject `price`, `total`, `totalAmount`, `discount`, or `currency` values supplied directly by client payloads.
- Validate `quantity` strictly as a positive integer (> 0) within available stock bounds.
- Reject negative prices, discounts, or quantities that could invert charges or inflate wallet balances.

## 2. Cart, Coupon, Wallet, and Checkout Flows
- Mark orders as paid only after verified confirmation from the payment provider or a valid cryptographic webhook signature, never from a client-callable success endpoint.
- Enforce per-user and total redemption limits on coupons/promos to prevent reuse or unlimited stacking.
- Prevent race conditions when spending wallet balances, decrementing stock, or redeeming coupons by using atomic conditional updates (`UPDATE ... WHERE stock >= qty`) or row locking (`SELECT ... FOR UPDATE`) inside database transactions.
- Protect order creation, wallet deductions, and refunds/cancellations with idempotency checks so concurrent requests cannot trigger duplicate charges or refunds.

## 3. Order and Shipping Ownership
- Viewing order details, receipts, shipping labels, cancellations, or delivery confirmations must verify the caller owns that order.
- Ensure attackers cannot enumerate sequential order IDs to leak internal margins, admin notes, or customer addresses.

## 4. Webhook Security and Payment Secrets
- Payment webhook routes must verify cryptographic signatures against the raw unparsed request body using timing-safe comparison (`timingSafeEqual`).
- Reject missing or invalid signatures and store processed `event_id` values so replayed webhook deliveries remain idempotent.
- Payment gateway secret keys and webhook secrets must remain strictly in server environment variables and never be sent to browsers.
