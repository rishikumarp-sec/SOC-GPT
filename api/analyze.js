// Vercel serverless function: keeps the Groq key private on the server.
module.exports = async (req, res) => {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  const apiKey = process.env.GROQ_API_KEY;
  if (!apiKey) {
    return res.status(500).json({
      error: "GROQ_API_KEY is not set in Vercel environment variables (then redeploy).",
    });
  }

  try {
    const { systemPrompt, log } = req.body || {};
    if (!log) return res.status(400).json({ error: "No log provided" });

    const model = process.env.GROQ_MODEL || "llama-3.3-70b-versatile";
    const isReasoning = model.startsWith("openai/gpt-oss");

    const groqRes = await fetch("https://api.groq.com/openai/v1/chat/completions", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${apiKey}`,
      },
      body: JSON.stringify({
        model,
        max_completion_tokens: isReasoning ? 6000 : 2000,
        ...(isReasoning ? { reasoning_effort: "low" } : {}),
        temperature: 0.1,
        messages: [
          { role: "system", content: systemPrompt },
          { role: "user", content: `Analyze this security log:\n\n${log}` },
        ],
      }),
    });

    const data = await groqRes.json();
    if (!groqRes.ok) {
      return res.status(groqRes.status).json({
        error: data?.error?.message || `Groq returned status ${groqRes.status}`,
      });
    }
    return res.status(200).json(data);
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
};
