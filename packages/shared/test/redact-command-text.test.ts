// Audit OI-02 and WC-01: secrets inside free-text commands (hooks, allow rules) that used to reach
// the report. Every secret below is made up and contains the marker FAKE.
import { describe, expect, it } from "vitest";
import { detectSecretFormats, MAX_SNIPPET_CHARS, redactText, REDACTED } from "../src";

const leaks = (text: string): string[] => redactText(text).match(/FAKE[A-Za-z0-9+/=]{2,}/g) ?? [];

describe("redactText: secrets inside command text", () => {
  const cases: [string, string][] = [
    [
      "password with @",
      "pg_dump postgres://app:P@ssFAKEAw0rd9x@db.example.com:5432/app > /tmp/b.sql",
    ],
    [
      "password with /",
      "mongodump --uri mongodb://svc:Ab3/FAKEBdef+ghi9==@cluster0.example.net/db",
    ],
    ["https password with /", "curl -s https://admin:Secr3t/FAKEDPass9word@api.example.com/notify"],
    [
      "token as user name",
      "git pull https://0123FAKEC9abcdef0123456789abcdef01234567@git.example.com/o/r.git",
    ],
    [
      "PGP private key block",
      "gpg --import <<< '-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBFAKEEabc0123\n-----END PGP PRIVATE KEY BLOCK-----'",
    ],
    ["npm token", "echo npm_FAKEF0123456789abcdefghijklmnopqrstuv | npm login"],
    [
      "Hugging Face token",
      "huggingface-cli login --token-stdin <<< hf_FAKEGabcdefghijklmnopqrstuvwxyz012345",
    ],
    [
      "Slack webhook path",
      "curl -X POST https://hooks." +
        "slack.com/services/T00000000/B00000000/FAKEFAKEFAKEFAKEFAKEFAKE",
    ],
    [
      "bot token in a path",
      "curl -s https://api.telegram.org/bot123456789:FAKETGTOKENaaaabbbbccccdddd1111/sendMessage",
    ],
    [
      "?code= query value",
      "curl -s https://fn.example.net/api/notify?code=FAKEAZURECODEaaaa1111bbbb2222cccc==",
    ],
    [
      "#access_token= fragment",
      "open https://app.example.com/cb#access_token=FAKEFRAGaaaa1111bbbb2222&x=1",
    ],
    [
      "--token VALUE",
      "vercel deploy --prod --token FAKEVERCELTOKENaaaa1111bbbb && curl https://x.example",
    ],
    ["--password VALUE", "psql --password FAKEPSQLaaaa1111 -h db"],
    ["sshpass -p VALUE", "sshpass -p FAKEsshpassPW991 ssh deploy@10.0.0.5 'uptime'"],
    ["docker login -p VALUE", "docker login -u me -p FAKEDOCKERpw1 registry.example.com"],
    ["JSON body", `curl -d '{"api_key":"FAKEJSONAPIKEYaaaa1111bbbb"}' https://api.example.com`],
    [
      "quoted multi-word password",
      `mysql --password="first FAKEsecondword FAKEthirdword" -e 'select 1'`,
    ],
    ["quoted PASS variable", `DB_PASS="two FAKEwords9" ./run.sh`],
    [
      "allow rule with a bot token",
      "Bash(curl https://api.telegram.org/bot123456789:FAKEPERMTGTOKENaaaabbbbcccc1111/sendMessage:*)",
    ],
    ["allow rule with --token", "Bash(vercel deploy --token FAKEPERMVERCELaaaa1111bbbb:*)"],
  ];
  it.each(cases)("%s", (_name, text) => {
    expect(leaks(text)).toEqual([]);
    expect(redactText(text)).toContain(REDACTED);
  });

  it("keeps the structure of what it masks", () => {
    expect(redactText("pg_dump postgres://app:P@ssFAKEAw0rd9x@db.example.com:5432/app")).toBe(
      `pg_dump postgres://app:${REDACTED}@db.example.com:5432/app`,
    );
    expect(
      redactText(
        "curl https://api.telegram.org/bot123456789:FAKETGTOKENaaaabbbbccccdddd1111/sendMessage",
      ),
    ).toBe(`curl https://api.telegram.org/${REDACTED}/sendMessage`);
  });

  it("reports a password that contains @ as a credential, and the real host as its end", () => {
    expect(detectSecretFormats("postgres://app:P@ssFAKEAw0rd9x@db.example.com:5432/app")).toContain(
      "Supabase/Postgres connection string password",
    );
  });

  const quiet = [
    "open http://localhost:3000/@vite/client",
    "https://github.com/org/repo/pull/12?tab=files",
    "ssh -p 2222 deploy@host",
    "docker login -u me --password-stdin registry.example.com",
    "npm run build -- --mode production --verbose",
    "git clone git@github.com:org/repo.git",
    "curl https://user@example.com/x",
    "curl --key ./client.key --cert ./client.crt https://api.example.com",
    "gh auth login --with-token < token.txt",
  ];
  it.each(quiet)("leaves ordinary text alone: %s", (text) => {
    expect(redactText(text)).toBe(text);
  });
});

describe("redactText: long text", () => {
  it("masks a secret that straddles the snippet cut before cutting", () => {
    for (const at of [MAX_SNIPPET_CHARS - 30, MAX_SNIPPET_CHARS - 5, MAX_SNIPPET_CHARS - 1]) {
      const token = "ghp_FAKE" + "a1B2c3D4e5".repeat(4);
      const out = redactText("x".repeat(at) + " " + token + " tail");
      expect(out.endsWith("…[truncated]")).toBe(true);
      expect(out).not.toMatch(/FAKE|a1B2c3/);
    }
  });

  it("masks a connection string whose @ falls after the cut", () => {
    const out = redactText(
      "x".repeat(MAX_SNIPPET_CHARS - 20) +
        " postgres://u:FAKEpassword0123456789abcdef@db.example.com/x",
    );
    expect(out).not.toMatch(/FAKEpass/);
  });

  it("stays fast on hostile input", () => {
    const hostile = [
      "postgres://a:" + "@".repeat(200_000),
      "https://a:" + "b@".repeat(100_000),
      ("--token " + "-".repeat(10)).repeat(20_000),
      "https://" + "a/".repeat(100_000),
      `"api_key":"` + "a".repeat(200_000),
    ];
    for (const h of hostile) {
      const t = performance.now();
      redactText(h);
      expect(performance.now() - t).toBeLessThan(1000);
    }
  });
});
