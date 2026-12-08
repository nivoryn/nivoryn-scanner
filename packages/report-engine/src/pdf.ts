/**
 * PDF export renders the HTML report in a headless Chromium.
 * playwright-core is an optional peer dependency: the scanner works without it,
 * and this function explains how to enable PDF output when it is missing.
 */
export class PdfUnavailableError extends Error {}

interface PageLike {
  setContent(html: string, o?: object): Promise<void>;
  pdf(o: object): Promise<Uint8Array>;
}

interface BrowserLike {
  newContext(o?: object): Promise<{
    route(url: string, handler: (route: { abort(): Promise<void> }) => unknown): Promise<void>;
    newPage(): Promise<PageLike>;
  }>;
  close(): Promise<void>;
}

async function loadChromium(): Promise<{ launch(o?: object): Promise<BrowserLike> }> {
  for (const mod of ["playwright-core", "playwright"]) {
    try {
      const m = (await import(/* @vite-ignore */ mod)) as {
        chromium?: { launch(o?: object): Promise<BrowserLike> };
      };
      if (m.chromium) return m.chromium;
    } catch {
      // try next
    }
  }
  throw new PdfUnavailableError(
    "PDF export needs a headless Chromium. Install it with: npm i -g playwright-core && npx playwright install chromium — or export HTML (--format html) and use your browser's Print → Save as PDF.",
  );
}

/** Well-known locations of an installed Chrome/Chromium, tried when the bundled browser is missing. */
const SYSTEM_BROWSERS = [
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "/Applications/Chromium.app/Contents/MacOS/Chromium",
  "/usr/bin/google-chrome",
  "/usr/bin/google-chrome-stable",
  "/usr/bin/chromium",
  "/usr/bin/chromium-browser",
  "/opt/pw-browsers/chromium",
  "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
  "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
];

async function firstExisting(paths: string[]): Promise<string[]> {
  const { stat } = await import("node:fs/promises");
  const out: string[] = [];
  for (const p of paths) {
    try {
      const st = await stat(p);
      if (st.isFile()) out.push(p);
      else if (st.isDirectory()) {
        // Playwright layout: <dir>/chrome-linux64/chrome
        for (const sub of ["chrome-linux64/chrome", "chrome-linux/chrome"]) {
          try {
            if ((await stat(`${p}/${sub}`)).isFile()) out.push(`${p}/${sub}`);
          } catch {
            /* not present */
          }
        }
      }
    } catch {
      /* not present */
    }
  }
  return out;
}

export async function renderPdf(
  html: string,
  opts: { executablePath?: string } = {},
): Promise<Uint8Array> {
  const chromium = await loadChromium();
  const executablePath = opts.executablePath ?? process.env.NIVORYN_CHROMIUM_PATH;
  const attempts: (string | undefined)[] = executablePath
    ? [executablePath]
    : [undefined, ...(await firstExisting(SYSTEM_BROWSERS))];
  let browser: BrowserLike | undefined;
  let lastError: unknown;
  for (const path of attempts) {
    try {
      browser = await chromium.launch({
        headless: true,
        ...(path ? { executablePath: path } : {}),
      });
      break;
    } catch (err) {
      lastError = err;
    }
  }
  if (!browser) {
    throw new PdfUnavailableError(
      `Could not start headless Chromium (${String((lastError as Error)?.message ?? lastError).split("\n")[0]}). Run "npx playwright install chromium" or set NIVORYN_CHROMIUM_PATH to a Chrome/Chromium executable.`,
    );
  }
  try {
    // The report is self-contained and needs neither JavaScript nor the network. Both are switched
    // off, and every request is refused, so even an escaping bug in a report field could not run
    // script or send report content anywhere.
    const context = await browser.newContext({ javaScriptEnabled: false, offline: true });
    await context.route("**/*", (route) => route.abort());
    const page = await context.newPage();
    await page.setContent(html, { waitUntil: "load" });
    return await page.pdf({
      format: "A4",
      printBackground: true,
      margin: { top: "0", bottom: "12mm", left: "0", right: "0" },
    });
  } finally {
    await browser.close();
  }
}
