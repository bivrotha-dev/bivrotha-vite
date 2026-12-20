# @bivrotha/vite

A Vite plugin for Bivrotha: the loader snippet with Subresource Integrity, the Content-Security-Policy your page needs, and two build-time checks: events against your tracking plan, and secrets in the output.

```
npm i -D @bivrotha/vite
```

```ts
// vite.config.ts
import { defineConfig, loadEnv } from "vite";
import bivrotha from "@bivrotha/vite";

export default defineConfig(({ mode }) => ({
  plugins: [
    bivrotha({
      propertyKey: loadEnv(mode, process.cwd(), "VITE_").VITE_BIVROTHA_PROPERTY_KEY ?? "",
      schemas: "./schemas", // optional: fail the build on a track() the plan does not know
    }),
  ],
}));
```

The plugin needs `@bivrotha/sdk` installed (it reads the SDK's integrity hash from the installed package) and Vite 5 or later.

## Two ways to load the SDK

- **`mode: "bundle"` (default).** Your app imports `@bivrotha/sdk` and Vite bundles it. Nothing is injected into the page. The plugin warns when the build never imports the SDK, and emits the CSP your page needs.
- **`mode: "snippet"`.** The loader snippet is injected into every HTML page, with `data-bivrotha-snippet` on it. The snippet loads `bivrotha.global.js` from the CDN with the `integrity` hash of the SDK version you have installed, so a changed file on the CDN is not run. `sdkVersion` pins another version; a version that does not match the installed one is refused, because its hash would not match.

## What the build checks

- **Events against the plan** (`schemas`): scans `src` (`checkSrc`) for `track(...)` calls and fails the build with `file:line` for a name that is not in the plan. The same check as `bivrotha generate --check`. In `vite dev` it warns.
- **Secrets in the output:** a `bvk_` or `bvpat_` token in any chunk or text asset fails the build and names the chunk and the module that carried it (only the first characters of the token are printed). `failOnSecret: false` turns it into a warning. A `bvk_` or `bvpat_` value as `propertyKey` throws at once.

## Content-Security-Policy

`dist/bivrotha-csp.json` lists what the page needs, as directives to merge into your policy:

```json
{
  "script-src": ["'sha256-…'", "https://cdn.jsdelivr.net"],
  "connect-src": ["https://edge.bivrotha.com"]
}
```

The inline snippet is hashed, so `script-src` does not need `'unsafe-inline'`. With `csp: { emit: "meta" }` a `<meta http-equiv="Content-Security-Policy">` is injected into each page, merged into the one you already have; `"both"` does both. With `csp: { nonce }` the snippet and the script it injects carry the nonce. In `vite dev` the plugin asks the edge whether it answers from your dev origin and says what to add to the property's allowed origins when it does not.

## Options

| Option         | Default                          |                                                              |
| -------------- | -------------------------------- | ------------------------------------------------------------ |
| `propertyKey`  | required                         | The public key (`bvp_…`).                                    |
| `mode`         | `"bundle"`                       | `"bundle"` or `"snippet"`.                                   |
| `endpoint`     | `https://edge.bivrotha.com`      | Edge URL, also used for `connect-src`.                       |
| `sdkVersion`   | installed version                | Snippet only.                                                |
| `cdn`          | jsDelivr copy of the npm package | Snippet only.                                                |
| `schemas`      | off                              | Directory of `*.schema.json` files; enables the event check. |
| `checkSrc`     | `"src"`                          | Where `track(...)` calls are scanned for.                    |
| `csp.emit`     | `"file"`                         | `"file"`, `"meta"` or `"both"`.                              |
| `csp.nonce`    | none                             | Nonce for the inline snippet.                                |
| `failOnSecret` | `true`                           | Fail the build when a secret is in the output.               |

See [Loader and CSP](https://bivrotha.com/docs/sdks) and [lint rules](https://bivrotha.com/docs/lint) for the rest of the tooling.

## License

Apache-2.0.

Found a problem with this package or its docs? [Open an issue](https://github.com/bivrotha-dev/bivrotha-vite/issues/new?template=sdk.yml).
