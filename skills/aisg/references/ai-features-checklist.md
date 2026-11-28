# AI Features, Prompts, Agents, and Quota Security Checklist

Use this checklist whenever a project uses AI model SDKs, chat assistants, RAG pipelines, or tool-calling agents (`domains: ["ai_features"]`).

## 1. Prompt Injection and System Prompt Protection
- Keep system instructions isolated from untrusted user messages, uploaded files, database text, and fetched web pages using separate message roles (`system` vs `user`) instead of string concatenation.
- Never embed API keys, webhook secrets, internal database schemas, admin passwords, or confidential business bypass rules inside system prompts where prompt extraction can reveal them.
- Treat retrieved RAG context and external documents as untrusted data; mark boundaries clearly and validate actions in server code rather than relying on prompt wording alone.

## 2. AI Output Handling and Tool Execution
- Never pass raw AI model output straight into `eval()`, `new Function()`, shell commands (`exec`, `os.system`, `subprocess(..., shell=True)`), raw SQL queries, or unescaped HTML (`innerHTML`, `dangerouslySetInnerHTML`).
- Validate structured AI outputs and function-call arguments with strict server-side type, range, and allowlist checks before touching files, external URLs, or databases.

## 3. Access Control and Least Privilege on AI Tools
- Every tool or backend action invoked by an AI assistant must enforce user authentication and object ownership (`record.userId === currentUser.id`) in server code, never through prompt instructions.
- Require explicit user confirmation before destructive or financial tool calls such as deletions, refunds, money transfers, permission changes, or outbound emails.

## 4. Cost Controls and Provider Secret Safety
- Require authentication, per-user rate limits, input character caps, and maximum token or spending limits on AI endpoints to prevent denial-of-wallet abuse.
- Store AI provider keys (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `GOOGLE_API_KEY`) strictly in server environment variables; never place them in browser code or `NEXT_PUBLIC_`/`VITE_`/`REACT_APP_`/`EXPO_PUBLIC_` variables.
