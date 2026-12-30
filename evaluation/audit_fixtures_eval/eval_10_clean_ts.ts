import axios from "axios";

const ALLOWED_HOSTS = new Set(["api.example.com"]);

export async function safePartnerFetch(req: any, res: any) {
  const rawUrl: string = String(req.query.url || "");
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== "https:" || !ALLOWED_HOSTS.has(parsed.hostname)) {
    return res.status(400).json({ error: "invalid host" });
  }
  const resp = await axios.get(parsed.toString());
  return res.json({ status: resp.status });
}
