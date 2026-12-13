import { defineConfig } from "tsup";
import { readFileSync } from "node:fs";

// The scanner's version, so scan results name the nivoryn release whose code is bundled here.
const scanner = JSON.parse(
  readFileSync(new URL("../scanner/package.json", import.meta.url), "utf8"),
) as { version: string };

// Everything is bundled (scanner sources, the MCP SDK, zod), as in the nivoryn CLI: installing
// nivoryn-mcp@x.y.z runs exactly the code that was tested, with nothing resolved at install time.
// Licenses of the bundled libraries: THIRD_PARTY_LICENSES.md.
export default defineConfig({
  entry: { server: "src/main.ts" },
  format: ["esm"],
  target: "node20",
  platform: "node",
  clean: true,
  sourcemap: false,
  noExternal: [/.*/],
  // Optional at run time and never used by these tools (PDF output, NIVORYN Team).
  external: ["playwright-core", "playwright", "@nivoryn/team"],
  define: { __NIVORYN_VERSION__: JSON.stringify(scanner.version) },
  banner: {
    js: 'import { createRequire as __nivorynCreateRequire } from "node:module"; const require = __nivorynCreateRequire(import.meta.url);',
  },
});
