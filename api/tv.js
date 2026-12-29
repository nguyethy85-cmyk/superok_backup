import { createDecipheriv } from "node:crypto";

const SOURCE = "https://raw.githubusercontent.com/huyhq92/m3u/refs/heads/main/output.m3u";

const M = [58,145,7,196,94,40,189,99,240,75,134,29,169,82,222,119];
const D = [235,132,249,36,243,151,181,189,217,160,87,195,253,105,42,254,203,208,228,22,78,137,88,1,252,76,156,237,73,86,50,86];

const key = Buffer.from(D.map((v, i) => v ^ M[i % M.length]));

function decryptPlaylist(text) {
  const clean = text.replace(/^\uFEFF/, "").trimStart();

  if (!clean.startsWith("HMENC1")) return text;

  const lines = clean.split(/\r?\n/).map(s => s.trim()).filter(Boolean);

  if (lines[0] !== "HMENC1" || lines.length < 2) {
    throw new Error("Sai định dạng HMENC1");
  }

  const raw = Buffer.from(lines.slice(1).join(""), "base64");

  if (raw.length < 28) {
    throw new Error("Dữ liệu mã hóa quá ngắn");
  }

  const iv = raw.subarray(0, 12);
  const ciphertext = raw.subarray(12, raw.length - 16);
  const tag = raw.subarray(raw.length - 16);

  const decipher = createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);

  return Buffer.concat([
    decipher.update(ciphertext),
    decipher.final()
  ]).toString("utf8");
}

export default async function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Content-Type", "text/plain; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");

  if (req.method !== "GET") {
    return res.status(405).send("Method not allowed");
  }

  try {
    const response = await fetch(SOURCE, { cache: "no-store" });

    if (!response.ok) {
      throw new Error(`GitHub HTTP ${response.status}`);
    }

    const playlist = decryptPlaylist(await response.text());
    return res.status(200).send(playlist);
  } catch (error) {
    return res.status(502).send(`Lỗi: ${error.message}`);
  }
}
