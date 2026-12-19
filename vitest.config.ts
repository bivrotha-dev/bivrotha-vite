import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

// In the monorepo, test against the SDK source (no build needed); the public mirror uses the npm package.
const src = fileURLToPath(new URL("../js/src/", import.meta.url));
const alias = existsSync(src)
  ? [
      { find: /^@bivrotha\/sdk\/codegen$/, replacement: `${src}codegen/index.ts` },
      { find: /^@bivrotha\/sdk\/loader$/, replacement: `${src}loader/index.ts` },
    ]
  : [];

export default defineConfig({
  resolve: { alias },
  test: { environment: "node", include: ["test/**/*.test.ts"], testTimeout: 30_000 },
});
