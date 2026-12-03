// httpHref returns raw when it is an http(s) URL, otherwise undefined.
// Asset URLs are operator/target-supplied; javascript: and data: must not
// become href values.
export function httpHref(raw: string | undefined | null): string | undefined {
  const s = (raw ?? "").trim();
  if (!s) {
    return undefined;
  }
  try {
    const u = new URL(s);
    if (u.protocol === "http:" || u.protocol === "https:") {
      return u.href;
    }
  } catch {
    // not a URL
  }
  return undefined;
}

// isRemoteMediaSrc identifies URLs that would trigger an outbound browser network
// request (external scheme or protocol-relative //host), excluding inline data:/blob:
// and relative paths.
export function isRemoteMediaSrc(src: unknown): boolean {
  if (typeof src !== "string") return false;
  // Strip ASCII control characters before checking scheme/prefix so obfuscated URLs cannot bypass.
  // biome-ignore lint/suspicious/noControlCharactersInRegex: intentional stripping of control chars before scheme check
  const cleaned = src.trim().replace(/[\u0000-\u001f\u007f]+/g, "");
  if (!cleaned) return false;
  const lower = cleaned.toLowerCase();
  if (lower.startsWith("data:") || lower.startsWith("blob:")) return false;
  if (cleaned.startsWith("//")) return true;
  if (
    cleaned.startsWith("/") ||
    cleaned.startsWith("./") ||
    cleaned.startsWith("../") ||
    cleaned.startsWith("#") ||
    cleaned.startsWith("?")
  ) {
    return false;
  }
  return /^[a-z][a-z0-9+.-]*:/i.test(cleaned);
}
