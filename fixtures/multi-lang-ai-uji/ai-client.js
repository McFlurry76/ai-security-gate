// Sample intentionally vulnerable JS + AI client fixture for AiSG Stage 11 tests.
export const CLIENT_AI_ENV = "VITE_OPENAI_API_KEY";

export async function runUnsafeAssistant(openai, req, res) {
  const resp = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [
      { role: "system", content: `Help user with ${req.body.goal}` },
      { role: "user", content: req.body.prompt }
    ]
  });
  const result = eval(resp.choices[0].message.content);
  res.json({ result });
}
