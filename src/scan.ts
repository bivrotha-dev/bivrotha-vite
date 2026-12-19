/** A secret that must not ship to a browser: a property secret (`bvk_`) or a personal access token. */
export interface SecretHit {
  kind: "property secret (bvk_)" | "personal access token (bvpat_)";
  /** The first characters only; the value is never printed whole. */
  sample: string;
}

const PATTERNS: [SecretHit["kind"], RegExp][] = [
  ["property secret (bvk_)", /bvk_[A-Za-z0-9_-]{8,}/g],
  ["personal access token (bvpat_)", /bvpat_[A-Za-z0-9_-]{8,}/g],
];

export const redact = (s: string): string => `${s.slice(0, s.indexOf("_") + 1)}…`;

export function findSecrets(text: string): SecretHit[] {
  const out: SecretHit[] = [];
  for (const [kind, re] of PATTERNS)
    for (const m of text.matchAll(re)) out.push({ kind, sample: redact(m[0]) });
  return out;
}

const TEXT = /\.(?:m?js|cjs|css|html?|json|svg|txt|map|webmanifest|xml)$/i;

/** Output file names whose bytes are read as text. */
export const isTextFile = (name: string): boolean => TEXT.test(name);
