// @bivrotha/vite: the Bivrotha loader snippet with Subresource Integrity, the Content-Security-Policy
// the page needs, and two build-time checks (events against the tracking plan, secrets in the
// output). See README.md.
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { relative, resolve } from "node:path";
import { checkEvents, loadSchemaDir, type PlanIo } from "@bivrotha/sdk/codegen";
import { DEFAULT_CDN, loaderSnippet } from "@bivrotha/sdk/loader";
import type { HtmlTagDescriptor, Plugin, ResolvedConfig } from "vite";
import { type CspReport, cspReport, inlineHash, mergeCspMeta } from "./csp";
import { installedManifest } from "./manifest";
import { findSecrets, isTextFile } from "./scan";

export type { CspReport } from "./csp";

export interface BivrothaOptions {
  /** The property's public key (`bvp_…`). A `bvk_` secret is refused. */
  propertyKey: string;
  /**
   * `bundle` (default): the app imports `@bivrotha/sdk`; nothing is injected and the build checks
   * the import. `snippet`: the loader snippet is injected into every HTML page.
   */
  mode?: "bundle" | "snippet";
  /** Edge base URL for the SDK and the CSP `connect-src`. Default `https://edge.bivrotha.com`. */
  endpoint?: string;
  /** SDK version for the snippet. Default: the installed `@bivrotha/sdk`; another version is refused. */
  sdkVersion?: string;
  /** Where the snippet loads the SDK from. Default the jsDelivr copy of the npm package. */
  cdn?: string;
  /** Directory of `*.schema.json` files (the tracking plan). Setting it enables the event check. */
  schemas?: string;
  /** Source directory scanned for `track(...)` calls. Default `src`. */
  checkSrc?: string;
  csp?: {
    /**
     * `file` (default) writes dist/bivrotha-csp.json; `meta` injects a CSP `<meta>` into each page
     * (merged into an existing one); `both` does both.
     */
    emit?: "file" | "meta" | "both";
    /** CSP nonce for the inline snippet and the SDK script it injects (snippet mode). */
    nonce?: string;
  };
  /** Fail the build when a `bvk_` or `bvpat_` secret is in the output. Default true. */
  failOnSecret?: boolean;
}

const DEFAULT_EDGE = "https://edge.bivrotha.com";
export const CSP_FILE = "bivrotha-csp.json";
const MARK = "data-bivrotha-snippet";

const nodeIo: PlanIo = {
  readdir: (d) => readdirSync(d),
  isDir: (p) => statSync(p).isDirectory(),
  read: (p) => readFileSync(p, "utf8"),
};

/** Whether the edge answers a browser preflight from `origin` for this key (undefined: no answer). */
export async function originAllowed(
  endpoint: string,
  key: string,
  origin: string,
  f: typeof fetch = fetch,
): Promise<boolean | undefined> {
  try {
    const r = await f(`${endpoint.replace(/\/$/, "")}/v1/batch?k=${encodeURIComponent(key)}`, {
      method: "OPTIONS",
      headers: {
        origin,
        "access-control-request-method": "POST",
        "access-control-request-headers": "content-type",
      },
      signal: AbortSignal.timeout(3000),
    });
    const allow = r.headers.get("access-control-allow-origin");
    return allow === origin || allow === "*";
  } catch {
    return undefined;
  }
}

/** The text between the `<script>` tags of the loader snippet: what CSP hashes. */
const scriptBody = (html: string): string => {
  const m = /^<script[^>]*>([\s\S]*)<\/script>$/.exec(html);
  if (!m || m[1] === undefined) throw new Error("@bivrotha/vite: unexpected loader snippet");
  return m[1];
};

export default function bivrotha(options: BivrothaOptions): Plugin {
  const mode = options.mode ?? "bundle";
  if (mode !== "bundle" && mode !== "snippet")
    throw new Error(`@bivrotha/vite: mode must be "bundle" or "snippet", not "${String(mode)}"`);
  const emit = options.csp?.emit ?? "file";
  if (emit !== "file" && emit !== "meta" && emit !== "both")
    throw new Error('@bivrotha/vite: csp.emit must be "file", "meta" or "both"');
  if (typeof options.propertyKey !== "string")
    throw new Error("@bivrotha/vite: propertyKey is required");
  if (/^bv(k|pat)_/.test(options.propertyKey))
    throw new Error(
      "@bivrotha/vite: propertyKey starts with bvk_ or bvpat_, which is a secret. Use the property's public key (bvp_…); secrets belong on a server.",
    );
  if (mode === "snippet" && !options.propertyKey)
    throw new Error('@bivrotha/vite: mode "snippet" needs propertyKey');
  const endpoint = (options.endpoint ?? DEFAULT_EDGE).replace(/\/$/, "");
  const cdn = (options.cdn ?? DEFAULT_CDN).replace(/\/$/, "");
  const failOnSecret = options.failOnSecret ?? true;
  const wantFile = emit === "file" || emit === "both";
  const wantMeta = emit === "meta" || emit === "both";

  let config: ResolvedConfig;
  let integrity = "";
  let version = "";
  const hashes = new Set<string>();
  const report = (): CspReport =>
    cspReport({
      hashes: [...hashes],
      cdnOrigin: mode === "snippet" ? new URL(cdn).origin : undefined,
      endpointOrigin: new URL(endpoint).origin,
      nonce: options.csp?.nonce,
    });

  return {
    name: "bivrotha",
    // after vite:build-html, so generateBundle sees the finished pages
    enforce: "post",

    configResolved(c) {
      config = c;
      if (mode !== "snippet") return;
      const m = installedManifest(c.root);
      const file = m.files["bivrotha.global.js"];
      if (!file?.integrity)
        throw new Error(
          `@bivrotha/vite: the installed @bivrotha/sdk ${m.version} has no integrity for bivrotha.global.js in its manifest`,
        );
      if (options.sdkVersion && options.sdkVersion !== m.version)
        throw new Error(
          `@bivrotha/vite: sdkVersion ${options.sdkVersion} is not the installed @bivrotha/sdk ${m.version}. The SRI hash comes from the installed package: install that version.`,
        );
      version = m.version;
      integrity = file.integrity;
    },

    buildStart() {
      if (!options.schemas) return;
      const dir = resolve(config.root, options.schemas);
      const src = resolve(config.root, options.checkSrc ?? "src");
      if (!existsSync(dir)) this.error(`@bivrotha/vite: schemas directory ${dir} does not exist`);
      if (!existsSync(src)) this.error(`@bivrotha/vite: checkSrc directory ${src} does not exist`);
      const r = checkEvents(loadSchemaDir(dir, nodeIo), src, nodeIo);
      if (r.sites === 0)
        this.warn(
          `@bivrotha/vite: no track(...) call sites found in ${relative(config.root, src) || "."}`,
        );
      if (!r.unknown.length) return;
      const lines = r.unknown.map(
        (u) => `  ${relative(config.root, u.file)}:${u.line}:${u.column} "${u.name}"`,
      );
      const msg = `@bivrotha/vite: ${r.unknown.length} tracked event(s) have no schema in ${options.schemas}:\n${lines.join("\n")}`;
      // while developing, a typo is a warning; the build fails
      if (config.command === "serve") this.warn(msg);
      else this.error(msg);
    },

    transformIndexHtml(html) {
      const tags: HtmlTagDescriptor[] = [];
      let out = html;
      if (mode === "snippet" && !html.includes(MARK)) {
        const body = scriptBody(
          loaderSnippet({
            propertyKey: options.propertyKey,
            version,
            integrity,
            cdn,
            ...(options.endpoint ? { init: { endpoint } } : {}),
            ...(options.csp?.nonce ? { nonce: options.csp.nonce } : {}),
          }),
        );
        hashes.add(inlineHash(body));
        tags.push({
          tag: "script",
          attrs: { [MARK]: "", ...(options.csp?.nonce ? { nonce: options.csp.nonce } : {}) },
          children: body,
          injectTo: "head-prepend",
        });
      }
      if (config.command !== "build" || !wantMeta) return { html: out, tags };
      const r = report();
      const merged = mergeCspMeta(out, r);
      if (merged !== undefined) out = merged;
      else
        tags.unshift({
          tag: "meta",
          attrs: { "http-equiv": "Content-Security-Policy", content: r.header },
          injectTo: "head-prepend",
        });
      return { html: out, tags };
    },

    generateBundle(_o, bundle) {
      if (config.build.ssr) return;
      const root = config.root;
      const rel = (id: string) => (id.startsWith(root) ? relative(root, id) : id);
      const fail = (m: string) => (failOnSecret ? this.error(m) : this.warn(m));
      const advice = "It would ship to every visitor; keep secrets on a server.";

      for (const [file, item] of Object.entries(bundle)) {
        if (item.type === "chunk") {
          const hit = findSecrets(item.code)[0];
          if (!hit) continue;
          const from = Object.entries(item.modules)
            .filter(([, m]) => m.code && findSecrets(m.code).length)
            .map(([id]) => rel(id));
          const where = from.length ? `, from ${from.join(", ")}` : "";
          fail(
            `@bivrotha/vite: a ${hit.kind} (${hit.sample}) is in the output chunk "${file}"${where}. ${advice}`,
          );
        } else if (isTextFile(file)) {
          const text =
            typeof item.source === "string" ? item.source : Buffer.from(item.source).toString();
          const hit = findSecrets(text)[0];
          if (hit)
            fail(
              `@bivrotha/vite: a ${hit.kind} (${hit.sample}) is in the output file "${file}". ${advice}`,
            );
        }
      }

      const hasPage = Object.keys(bundle).some((f) => f.endsWith(".html"));
      if (mode === "bundle" && hasPage) {
        const imports = Object.values(bundle).some(
          (i) => i.type === "chunk" && i.moduleIds.some((id) => /@bivrotha[\\/]sdk\b/.test(id)),
        );
        if (!imports)
          this.warn(
            '@bivrotha/vite: mode "bundle" but no module imports @bivrotha/sdk. Import it in your app, or use mode "snippet" to inject the loader.',
          );
      }

      if (wantFile && hasPage)
        this.emitFile({
          type: "asset",
          fileName: CSP_FILE,
          source: `${JSON.stringify(report(), null, 2)}\n`,
        });
    },

    configureServer(server) {
      if (!options.propertyKey) return;
      server.httpServer?.once("listening", () => {
        const addr = server.httpServer?.address();
        if (!addr || typeof addr === "string") return;
        const scheme = server.config.server.https ? "https" : "http";
        const origin = `${scheme}://localhost:${addr.port}`;
        void originAllowed(endpoint, options.propertyKey, origin).then((ok) => {
          if (ok === false)
            server.config.logger.warn(
              `\n  bivrotha: the edge does not allow the page origin ${origin} for this property, so events from this dev server are refused (403 origin_not_allowed).\n  Use a development property with its own key and add this origin to its allowed origins; that keeps test traffic out of production data.\n`,
            );
        });
      });
    },
  };
}
