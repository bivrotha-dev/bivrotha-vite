import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";

export interface SdkManifest {
  version: string;
  files: Record<string, { integrity: string }>;
}

/** `dist/manifest.json` of the `@bivrotha/sdk` installed for the project at `root`. */
export function installedManifest(root: string): SdkManifest {
  let path: string;
  try {
    path = createRequire(join(root, "package.json")).resolve("@bivrotha/sdk/manifest.json");
  } catch {
    throw new Error(
      `@bivrotha/vite: @bivrotha/sdk is not installed in ${root}. Install it (npm install @bivrotha/sdk); the plugin reads the SRI hash from the installed package, never from the network.`,
    );
  }
  const m = JSON.parse(readFileSync(path, "utf8")) as Partial<SdkManifest>;
  if (!m.version || !m.files) throw new Error(`@bivrotha/vite: ${path} is not an SDK manifest`);
  return m as SdkManifest;
}
