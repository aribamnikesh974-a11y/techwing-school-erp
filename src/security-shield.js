const BLOCKED_EXTENSIONS = new Set([
  ".exe", ".dll", ".bat", ".cmd", ".com", ".msi", ".scr", ".pif", ".vbs",
  ".js", ".jse", ".wsf", ".wsh", ".ps1", ".hta", ".jar", ".apk", ".ipa",
  ".php", ".phtml", ".sh", ".bash", ".svg", ".htm", ".html"
]);

const ALLOWED_UPLOAD_MIME = new Set([
  "image/jpeg",
  "image/png",
  "image/webp",
  "application/pdf",
  "text/csv"
]);

const SPAM_PHRASES = [
  "act now",
  "urgent wire",
  "verify your bank",
  "claim prize",
  "crypto giveaway",
  "free gift card",
  "reset password immediately",
  "unusual sign-in",
  "account suspended",
  "click here to unlock"
];

const SHORTENER_HOSTS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rb.gy"
]);

const memoryBuckets = new Map();

export function securityHeaders(extra = {}) {
  return {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=(self), geolocation=(self), microphone=()",
    "content-security-policy":
      "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none';",
    ...extra
  };
}

export function rateLimit(key, maxRequests = 120, windowMs = 60_000) {
  const now = Date.now();
  const current = memoryBuckets.get(key) || { count: 0, resetAt: now + windowMs };
  if (now > current.resetAt) {
    current.count = 0;
    current.resetAt = now + windowMs;
  }
  current.count += 1;
  memoryBuckets.set(key, current);
  return {
    allowed: current.count <= maxRequests,
    remaining: Math.max(0, maxRequests - current.count),
    resetAt: current.resetAt
  };
}

export function scanUploadHeuristic({ filename = "", mimeType = "", bytes = new Uint8Array(0) }) {
  const lowerName = String(filename).toLowerCase();
  for (const ext of BLOCKED_EXTENSIONS) {
    if (lowerName.endsWith(ext)) {
      return { safe: false, reason: `Blocked executable or active file extension (${ext})` };
    }
  }

  const normalizedMime = String(mimeType || "").toLowerCase();
  if (normalizedMime && !ALLOWED_UPLOAD_MIME.has(normalizedMime)) {
    return { safe: false, reason: `Disallowed MIME type (${normalizedMime})` };
  }

  if (bytes.byteLength === 0) {
    return { safe: false, reason: "Empty file rejected" };
  }

  if (bytes.byteLength > 5_000_000) {
    return { safe: false, reason: "File exceeds 5 MB limit" };
  }

  const isPng =
    bytes.length >= 4 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47;
  const isJpeg =
    bytes.length >= 3 &&
    bytes[0] === 0xff &&
    bytes[1] === 0xd8 &&
    bytes[2] === 0xff;
  const isWebp =
    bytes.length >= 12 &&
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50;
  const isPdf =
    bytes.length >= 4 &&
    bytes[0] === 0x25 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x44 &&
    bytes[3] === 0x46;

  if (normalizedMime === "image/png" && !isPng) {
    return { safe: false, reason: "PNG signature mismatch" };
  }
  if (normalizedMime === "image/jpeg" && !isJpeg) {
    return { safe: false, reason: "JPEG signature mismatch" };
  }
  if (normalizedMime === "image/webp" && !isWebp) {
    return { safe: false, reason: "WebP signature mismatch" };
  }
  if (normalizedMime === "application/pdf" && !isPdf) {
    return { safe: false, reason: "PDF signature mismatch" };
  }

  const snippet = new TextDecoder("latin1").decode(bytes.slice(0, 4096));
  if (
    snippet.startsWith("MZ") ||
    snippet.startsWith("#!") ||
    /<script[\s>]|javascript:|vbscript:|onload=|onerror=/i.test(snippet)
  ) {
    return { safe: false, reason: "Executable or embedded script signature detected" };
  }

  return { safe: true, reason: "Passed heuristic scan" };
}

export function scanMessageAntiPhishingSpam(text = "", allowedDomains = []) {
  const value = String(text || "");
  const lower = value.toLowerCase();
  const reasons = [];

  let phraseHits = 0;
  for (const phrase of SPAM_PHRASES) {
    if (lower.includes(phrase)) phraseHits += 1;
  }
  if (phraseHits >= 2) {
    reasons.push("Multiple spam or phishing lure phrases detected");
  }

  const urls = value.match(/https?:\/\/[^\s)]+/gi) || [];
  for (const rawUrl of urls) {
    try {
      const parsed = new URL(rawUrl);
      const host = parsed.hostname.toLowerCase();
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
        reasons.push(`IP-address URL blocked: ${host}`);
      }
      if (host.startsWith("xn--")) {
        reasons.push(`Punycode/IDN lookalike domain flagged: ${host}`);
      }
      if (SHORTENER_HOSTS.has(host)) {
        reasons.push(`URL shortener flagged: ${host}`);
      }
      if (
        allowedDomains.length > 0 &&
        !allowedDomains.some((d) => host === d || host.endsWith(`.${d}`))
      ) {
        reasons.push(`Unapproved external link flagged: ${host}`);
      }
    } catch {
      reasons.push("Malformed URL detected");
    }
  }

  return {
    allowed: reasons.length === 0,
    flagged: reasons.length > 0,
    reasons
  };
}
