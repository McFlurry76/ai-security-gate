# Web, Backend/API, Database, Frontend, and Infrastructure Checklist

Use this checklist to spot logic and access-control flaws that pattern scanners alone cannot verify.

## 1. Authentication and Sessions
- Every private or admin route must verify session or token validity on the server before performing any action.
- Token signing (such as JWT) must read keys strictly from server environment variables, enforce an explicit safe algorithm (never `none`, never raw `decode` alone), and check expiration (`exp`).
- Passwords must be hashed with slow password-hashing algorithms (`bcrypt`, `argon2`, or `scrypt`), never `md5` or `sha1`, and never returned in API responses or logs.
- Password reset tokens must be cryptographically random, short-lived, single-use, and bound to one account.
- Login, signup, password reset, and OTP routes should enforce rate limiting.

## 2. Authorization, Access Control, and IDOR
- **Object ownership (IDOR):** Every route accepting an order, user, document, address, or transaction ID must verify ownership on the server (`record.userId === req.user.id`) unless the caller is an authorized admin.
- **Admin privileges:** Role checks (`admin`, `staff`) must be enforced on every server endpoint, not only by hiding UI buttons in the browser.
- **Multi-tenant isolation:** Listing queries, exports, and bulk updates must scope results to the authenticated owner or tenant.

## 3. Database Queries and User Input
- Use parameterized queries or safe ORM methods everywhere; never concatenate user input into SQL text or unsafe raw methods.
- Reject arbitrary sort columns, table names, or raw filters from requests unless validated against a strict allowlist.
- Database backups, `.env` files, or credentials must never be accessible inside web-served public folders.

## 4. Frontend and Web Configuration
- Server secrets must never use client-exposed prefixes (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_`).
- Avoid inserting untrusted input into raw HTML sinks (`dangerouslySetInnerHTML`, `innerHTML`, `document.write`).
- Prefer `HttpOnly`, `Secure`, and `SameSite` cookies over `localStorage` or `sessionStorage` for sensitive auth tokens.
- CORS must never combine wildcard/reflected arbitrary origins with `credentials: true`.
- Server-side outbound fetches (SSRF) must enforce allowed domain lists and reject loopback/private IP targets.

## 5. Infrastructure and Server Hardening
- Docker containers should avoid running as `root` when unneeded and must never bake `.env` files or private keys into images.
- Debug endpoints, internal admin panels, or sensitive API specs must not remain exposed without authentication in production.
- Production session cookies must enforce `HttpOnly`, `Secure`, and strict/lax `SameSite` flags.

## 6. Database Least Privilege, Backups, and Environment Separation
- Application database accounts should use least-privilege permissions needed by the app rather than superuser accounts (`postgres`, `root`, or cluster admin).
- Development, staging, and production databases and credentials must be strictly isolated.
- Database dumps (`.sql`, `.dump`, backup archives) must remain encrypted and stored privately outside web-accessible paths.
- Passive AI database checks only inspect source code and config files and must never connect directly to production databases.
