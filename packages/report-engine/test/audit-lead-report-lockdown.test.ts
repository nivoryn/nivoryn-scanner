import { describe, expect, it } from "vitest";
import { existsSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { scan } from "../../scanner/src/scan";
import { renderHtml, renderPdf } from "../src";

const PROJECTS = join(__dirname, "../../../tests/fixtures/projects");
const CHROMIUM = process.env.NIVORYN_CHROMIUM_PATH ?? "/opt/pw-browsers/chromium";

let playwright = false;
try {
  // A variable specifier: playwright-core is an optional peer, absent in the public repository,
  // so the type checker must not require its declarations.
  const optionalPeer = "playwright-core";
  await import(optionalPeer);
  playwright = true;
} catch {
  playwright = false;
}

describe("report lockdown", () => {
  it("the HTML report carries a Content-Security-Policy that blocks script and network", async () => {
    const result = await scan({ path: join(PROJECTS, "risky-agency-project"), home: "/x" });
    const html = renderHtml(result);
    const csp = /<meta http-equiv="Content-Security-Policy" content="([^"]+)">/.exec(html)?.[1];
    expect(csp).toBeDefined();
    expect(csp).toContain("default-src 'none'");
    expect(csp).not.toContain("script-src");
    expect(html).not.toMatch(/<script/i);
  });

  it.skipIf(!playwright || !existsSync(CHROMIUM))(
    "the PDF renderer runs no script and makes no request, even for hostile HTML",
    async () => {
      let hits = 0;
      const server = createServer((_req, res) => {
        hits++;
        res.end("x");
      });
      await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
      const { port } = server.address() as AddressInfo;
      const base = `http://127.0.0.1:${port}`;
      const html = `<!doctype html><html><head><meta charset="utf-8"></head><body><h1>t</h1>
<img src="${base}/img"><link rel="stylesheet" href="${base}/css">
<script>fetch("${base}/js")</script></body></html>`;
      try {
        const pdf = await renderPdf(html, { executablePath: CHROMIUM });
        expect(Buffer.from(pdf.slice(0, 5)).toString()).toBe("%PDF-");
        expect(hits).toBe(0);
      } finally {
        server.close();
      }
    },
    60_000,
  );
});
