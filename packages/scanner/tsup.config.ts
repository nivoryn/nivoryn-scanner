import { defineConfig } from "tsup";
import { readFileSync } from "node:fs";

const pkg = JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8")) as {
  version: string;
};

export default defineConfig({
  entry: { cli: "src/bin.ts", index: "src/index.ts" },
  format: ["esm"],
  target: "node20",
  platform: "node",
  clean: true,
  sourcemap: false,
  // Everything is bundled: internal workspace packages and the four runtime libraries. Installing
  // nivoryn@x.y.z then runs exactly the code that was tested and published, with no dependency
  // resolved at install time (no version ranges, nothing to substitute). Licenses of the bundled
  // libraries: THIRD_PARTY_LICENSES.md.
  noExternal: [/^@nivoryn\/(?!team$)/, "commander", "js-yaml", "jsonc-parser", "picocolors", "zod"],
  // NIVORYN Team is a separately licensed package: loaded at run time when installed, never bundled.
  external: ["playwright-core", "playwright", "@nivoryn/team"],
  define: { __NIVORYN_VERSION__: JSON.stringify(pkg.version) },
  // commander is CommonJS and requires Node built-ins ("events", "child_process" for its
  // sub-command feature, which nivoryn does not use): give the ES module bundle a require().
  banner: {
    js: 'import { createRequire as __nivorynCreateRequire } from "node:module"; const require = __nivorynCreateRequire(import.meta.url);',
  },
});
