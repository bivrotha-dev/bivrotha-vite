import { describe, expect, it } from "vitest";
import { cspReport, findCspMeta, inlineHash, mergeCsp, mergeCspMeta } from "../src/csp";
import { findSecrets, isTextFile } from "../src/scan";

describe("csp", () => {
  it("hashes the exact script text", () => {
    // sha256("") in base64
    expect(inlineHash("")).toBe("'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='");
  });

  it("lists the entries the snippet needs and keeps 'self'", () => {
    const r = cspReport({
      hashes: ["'sha256-abc='", "'sha256-abc='"],
      cdnOrigin: "https://cdn.jsdelivr.net",
      endpointOrigin: "https://edge.bivrotha.com",
      nonce: "n0nce",
    });
    expect(r.inlineHashes).toEqual(["'sha256-abc='"]);
    expect(r.scriptSrc).toEqual([
      "'self'",
      "'sha256-abc='",
      "'nonce-n0nce'",
      "https://cdn.jsdelivr.net",
    ]);
    expect(r.connectSrc).toEqual(["'self'", "https://edge.bivrotha.com"]);
    expect(r.header).toBe(
      "script-src 'self' 'sha256-abc=' 'nonce-n0nce' https://cdn.jsdelivr.net; connect-src 'self' https://edge.bivrotha.com",
    );
  });

  it("merges into an existing policy without losing its directives", () => {
    const add = { scriptSrc: ["'self'", "'sha256-x='"], connectSrc: ["'self'", "https://e.test"] };
    expect(mergeCsp("default-src 'self'; img-src *; script-src 'self' https://a.test", add)).toBe(
      "default-src 'self'; img-src *; script-src 'self' https://a.test 'sha256-x='; connect-src 'self' https://e.test",
    );
    // no script-src and no default-src: not restricted, left alone
    expect(mergeCsp("img-src 'self'", add)).toBe("img-src 'self'");
    // 'none' cannot stay next to another source
    expect(mergeCsp("script-src 'none'; connect-src 'none'", add)).toBe(
      "script-src 'self' 'sha256-x='; connect-src 'self' https://e.test",
    );
    expect(mergeCsp("script-src *", add)).toBe("script-src *");
  });

  it("merges into the page's CSP meta tag, in either quote style", () => {
    const add = { scriptSrc: ["'sha256-x='"], connectSrc: ["https://e.test"] };
    const html = `<head><meta http-equiv="Content-Security-Policy" content="default-src 'self'"></head>`;
    expect(findCspMeta(html)?.content).toBe("default-src 'self'");
    expect(mergeCspMeta(html, add)).toContain(
      `content="default-src 'self'; script-src 'self' 'sha256-x='; connect-src 'self' https://e.test"`,
    );
    expect(mergeCspMeta("<head></head>", add)).toBeUndefined();
  });
});

describe("secret scan", () => {
  it("finds property secrets and personal access tokens, and prints only the prefix", () => {
    const hits = findSecrets(
      `a="bvk_live_abcdefgh"; b='bvpat_0123456789abcdef'; c="bvp_public_key"`,
    );
    expect(hits.map((h) => h.kind)).toEqual([
      "property secret (bvk_)",
      "personal access token (bvpat_)",
    ]);
    expect(JSON.stringify(hits)).not.toContain("abcdefgh");
    expect(hits[0]?.sample).toBe("bvk_…");
  });

  it("ignores short look-alikes such as a prefix check", () => {
    expect(findSecrets(`if (k.startsWith("bvk_")) throw new Error("bvk_ is a secret")`)).toEqual(
      [],
    );
  });

  it("reads text outputs only", () => {
    expect(isTextFile("assets/a.js")).toBe(true);
    expect(isTextFile("assets/a.png")).toBe(false);
  });
});
