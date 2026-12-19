import { createHash } from "node:crypto";

/** What a page needs in its Content-Security-Policy (written to dist/bivrotha-csp.json). */
export interface CspReport {
  scriptSrc: string[];
  connectSrc: string[];
  inlineHashes: string[];
  /** The two directives as one ready-to-send header value. */
  header: string;
}

/** CSP source expression for an inline script's exact text. */
export const inlineHash = (text: string): string =>
  `'sha256-${createHash("sha256").update(text, "utf8").digest("base64")}'`;

const uniq = (xs: string[]) => [...new Set(xs)];

export interface CspInput {
  /** Hashes of the injected inline scripts (`'sha256-…'`). */
  hashes: string[];
  /** Origin the SDK script loads from; only in snippet mode. */
  cdnOrigin?: string | undefined;
  endpointOrigin: string;
  nonce?: string | undefined;
}

/** The entries the SDK needs, plus `'self'` so the page's own scripts and requests keep working. */
export function cspReport(i: CspInput): CspReport {
  const hashes = uniq(i.hashes);
  const scriptSrc = uniq([
    "'self'",
    ...hashes,
    ...(i.nonce ? [`'nonce-${i.nonce}'`] : []),
    ...(i.cdnOrigin ? [i.cdnOrigin] : []),
  ]);
  const connectSrc = uniq(["'self'", i.endpointOrigin]);
  return {
    scriptSrc,
    connectSrc,
    inlineHashes: hashes,
    header: `script-src ${scriptSrc.join(" ")}; connect-src ${connectSrc.join(" ")}`,
  };
}

/**
 * Adds entries to the `script-src` and `connect-src` of an existing policy. A directive the policy
 * does not have starts from `default-src` (which governs it); with neither, the policy does not
 * restrict that kind of request and is left alone. Other directives are kept as written.
 */
export function mergeCsp(
  existing: string,
  add: { scriptSrc: string[]; connectSrc: string[] },
): string {
  const parts = existing
    .split(";")
    .map((p) => p.trim().split(/\s+/).filter(Boolean))
    .filter((p) => p.length > 0);
  const find = (name: string) => parts.find((p) => p[0]?.toLowerCase() === name);
  const fallback = find("default-src");
  for (const [name, extra] of [
    ["script-src", add.scriptSrc],
    ["connect-src", add.connectSrc],
  ] as const) {
    let dir = find(name);
    if (!dir) {
      if (!fallback) continue;
      dir = [name, ...fallback.slice(1)];
      parts.push(dir);
    }
    if (dir.includes("*")) continue;
    const have = new Set(dir.map((v) => v.toLowerCase()));
    for (const v of extra) if (!have.has(v.toLowerCase())) dir.push(v);
    // 'none' cannot sit next to another source
    if (dir.length > 2) {
      const none = dir.findIndex((v, i) => i > 0 && v.toLowerCase() === "'none'");
      if (none > 0) dir.splice(none, 1);
    }
  }
  return parts.map((p) => p.join(" ")).join("; ");
}

const META = /<meta\b[^>]*\bhttp-equiv\s*=\s*["']?Content-Security-Policy["']?[^>]*>/i;

/** The page's CSP `<meta>` tag and its content, when it has one. */
export function findCspMeta(html: string): { tag: string; content: string } | undefined {
  const tag = META.exec(html)?.[0];
  if (!tag) return undefined;
  const c = /\bcontent\s*=\s*(?:"([^"]*)"|'([^']*)')/i.exec(tag);
  return { tag, content: (c?.[1] ?? c?.[2] ?? "").replace(/&#39;|&apos;/g, "'") };
}

/** The HTML with the entries added to its existing CSP `<meta>`; undefined when it has none. */
export function mergeCspMeta(
  html: string,
  add: { scriptSrc: string[]; connectSrc: string[] },
): string | undefined {
  const meta = findCspMeta(html);
  if (!meta) return undefined;
  const merged = mergeCsp(meta.content, add).replace(/"/g, "&quot;");
  const tag = meta.tag.replace(/\bcontent\s*=\s*(?:"[^"]*"|'[^']*')/i, () => `content="${merged}"`);
  return html.replace(meta.tag, () => tag);
}
