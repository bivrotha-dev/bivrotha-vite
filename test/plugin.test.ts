import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { build } from "vite";
import { afterEach, describe, expect, it } from "vitest";
import bivrotha, { type BivrothaOptions, originAllowed } from "../src/index";

const INTEGRITY = "sha384-FIXTUREFIXTUREFIXTUREFIXTUREFIXTUREFIXTUREFIXTUREFIXTUREFIXTURE12345678";
const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

/** A fixture app whose node_modules holds a stand-in `@bivrotha/sdk` with a manifest. */
function app(files: Record<string, string>): string {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "bv-vite-")));
  dirs.push(root);
  const all: Record<string, string> = {
    "package.json": '{"name":"fixture","type":"module"}',
    "index.html": `<!doctype html><html><head><title>x</title></head><body><div id="r"></div><script type="module" src="/src/main.ts"></script></body></html>`,
    "src/main.ts": `import { track } from "@bivrotha/sdk";\ntrack("signup");\n`,
    "node_modules/@bivrotha/sdk/package.json": JSON.stringify({
      name: "@bivrotha/sdk",
      version: "9.9.9",
      type: "module",
      exports: { ".": "./index.js", "./manifest.json": "./dist/manifest.json" },
    }),
    "node_modules/@bivrotha/sdk/index.js": "export const track = () => {};\n",
    "node_modules/@bivrotha/sdk/dist/manifest.json": JSON.stringify({
      version: "9.9.9",
      files: { "bivrotha.global.js": { integrity: INTEGRITY } },
    }),
    ...files,
  };
  for (const [f, text] of Object.entries(all)) {
    mkdirSync(dirname(join(root, f)), { recursive: true });
    writeFileSync(join(root, f), text);
  }
  return root;
}

const run = (root: string, o: Partial<BivrothaOptions> = {}) =>
  build({
    root,
    configFile: false,
    logLevel: "silent",
    build: { outDir: "dist", emptyOutDir: true },
    plugins: [bivrotha({ propertyKey: "bvp_test_key", ...o })],
  });
// Vite writes quotes in attribute values as character references
const out = (root: string, f: string) =>
  readFileSync(join(root, "dist", f), "utf8").replace(/&#39;/g, "'");

describe("snippet mode", () => {
  it("injects the loader with the installed manifest's integrity and crossorigin", async () => {
    const root = app({});
    await run(root, { mode: "snippet" });
    const html = out(root, "index.html");
    expect(html).toContain(`"${INTEGRITY}"`);
    expect(html).toContain('crossOrigin="anonymous"');
    expect(html).toContain('"9.9.9"');
    expect(html).toContain("https://cdn.jsdelivr.net/npm/@bivrotha/sdk");
  });

  it("writes a CSP file whose hash matches the injected script", async () => {
    const root = app({});
    await run(root, { mode: "snippet" });
    const csp = JSON.parse(out(root, "bivrotha-csp.json"));
    const body = /<script data-bivrotha-snippet[^>]*>([\s\S]*?)<\/script>/.exec(
      out(root, "index.html"),
    )?.[1];
    expect(body).toBeTruthy();
    const hash = `'sha256-${createHash("sha256")
      .update(body ?? "")
      .digest("base64")}'`;
    expect(csp.inlineHashes).toEqual([hash]);
    expect(csp.scriptSrc).toContain(hash);
    expect(csp.scriptSrc).toContain("https://cdn.jsdelivr.net");
    expect(csp.connectSrc).toContain("https://edge.bivrotha.com");
    expect(csp.header).toContain(`script-src 'self' ${hash} https://cdn.jsdelivr.net`);
  });

  it("emit meta injects a CSP meta and writes no file; both does both", async () => {
    const meta = app({});
    await run(meta, { mode: "snippet", csp: { emit: "meta" } });
    expect(out(meta, "index.html")).toMatch(
      /<meta http-equiv="Content-Security-Policy" content="script-src 'self' 'sha256-/,
    );
    expect(() => out(meta, "bivrotha-csp.json")).toThrow();
    const both = app({});
    await run(both, { mode: "snippet", csp: { emit: "both" } });
    expect(out(both, "bivrotha-csp.json")).toContain("inlineHashes");
    expect(out(both, "index.html")).toContain("Content-Security-Policy");
  });

  it("merges into the CSP meta the page already has", async () => {
    const root = app({
      "index.html": `<!doctype html><html><head><meta http-equiv="Content-Security-Policy" content="default-src 'self'; img-src *"></head><body><script type="module" src="/src/main.ts"></script></body></html>`,
    });
    await run(root, { mode: "snippet", csp: { emit: "meta" } });
    const html = out(root, "index.html");
    expect(html.match(/Content-Security-Policy/g)).toHaveLength(1);
    expect(html).toContain("img-src *");
    expect(html).toMatch(
      /script-src 'self' 'sha256-[^;]+ https:\/\/cdn\.jsdelivr\.net; connect-src 'self' https:\/\/edge\.bivrotha\.com/,
    );
  });

  it("a nonce goes on the snippet and into the policy", async () => {
    const root = app({});
    await run(root, { mode: "snippet", csp: { nonce: "abc123" } });
    expect(out(root, "index.html")).toContain('nonce="abc123"');
    expect(JSON.parse(out(root, "bivrotha-csp.json")).scriptSrc).toContain("'nonce-abc123'");
  });

  it("refuses a version other than the installed one", async () => {
    await expect(run(app({}), { mode: "snippet", sdkVersion: "1.0.0" })).rejects.toThrow(
      /not the installed @bivrotha\/sdk 9\.9\.9/,
    );
  });
});

describe("bundle mode", () => {
  it("injects nothing and lists only the edge", async () => {
    const root = app({});
    await run(root);
    expect(out(root, "index.html")).not.toContain("data-bivrotha-snippet");
    const csp = JSON.parse(out(root, "bivrotha-csp.json"));
    expect(csp.inlineHashes).toEqual([]);
    expect(csp.header).toBe("script-src 'self'; connect-src 'self' https://edge.bivrotha.com");
  });
});

describe("secret scan", () => {
  it("fails the build and names the chunk and the module", async () => {
    const root = app({
      "src/main.ts": `import { track } from "@bivrotha/sdk";\ntrack("signup");\nexport const k = "bvk_live_abcdefgh";\nconsole.log(k);\n`,
    });
    const err = await run(root).then(
      () => undefined,
      (e: Error) => e,
    );
    expect(err?.message).toMatch(/property secret \(bvk_\)/);
    expect(err?.message).toMatch(/chunk "assets\/index-[^"]+\.js"/);
    expect(err?.message).toContain("src/main.ts");
    expect(err?.message).not.toContain("abcdefgh");
  });

  it("only warns with failOnSecret false", async () => {
    const root = app({
      "src/main.ts": `import "@bivrotha/sdk";\nconsole.log("bvpat_0123456789abcdef");\n`,
    });
    await expect(run(root, { failOnSecret: false })).resolves.toBeTruthy();
  });

  it("refuses a secret as the property key", () => {
    expect(() => bivrotha({ propertyKey: "bvk_live_abcdefgh" })).toThrow(/secret/);
    expect(() => bivrotha({ propertyKey: "bvpat_abcdefgh" })).toThrow(/secret/);
  });
});

describe("event check", () => {
  const schemas = {
    "schemas/signup.schema.json": JSON.stringify({ title: "signup", type: "object" }),
  };

  it("fails the build with each unknown event and its file:line", async () => {
    const root = app({
      ...schemas,
      "src/main.ts": `import { track } from "@bivrotha/sdk";\ntrack("signup");\ntrack("not_in_plan");\n`,
    });
    const err = await run(root, { schemas: "schemas" }).then(
      () => undefined,
      (e: Error) => e,
    );
    expect(err?.message).toMatch(/src\/main\.ts:3:1 "not_in_plan"/);
    expect(err?.message).not.toContain('"signup"');
  });

  it("passes when every event has a schema", async () => {
    const root = app(schemas);
    await expect(run(root, { schemas: "schemas" })).resolves.toBeTruthy();
  });
});

describe("dev origin reminder", () => {
  const answer = (allow: string | null): typeof fetch =>
    (async () =>
      new Response(null, {
        status: 204,
        headers: allow ? { "access-control-allow-origin": allow } : {},
      })) as typeof fetch;

  it("tells an allowed origin from a refused one, and stays quiet when offline", async () => {
    const o = "http://localhost:5173";
    expect(await originAllowed("https://e.test", "bvp_k", o, answer(o))).toBe(true);
    expect(await originAllowed("https://e.test", "bvp_k", o, answer("*"))).toBe(true);
    expect(await originAllowed("https://e.test", "bvp_k", o, answer(null))).toBe(false);
    const offline = (async () => {
      throw new Error("offline");
    }) as typeof fetch;
    expect(await originAllowed("https://e.test", "bvp_k", o, offline)).toBeUndefined();
  });
});
