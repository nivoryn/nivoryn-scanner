import { describe, expect, it } from "vitest";
import { join } from "node:path";
import { scan } from "../../scanner/src/scan";
import type { ParsedDocument } from "../src";
import { riskyLaunch } from "../src/rules/mcp";

/**
 * Audit fx/m12-docker-flags (scanner-evasion, smaller misses): container options that weaken
 * isolation were not reported: the host /var/run directory (it holds the Docker socket), seccomp or
 * AppArmor switched off, the host user or IPC namespace, and a -v value glued to the flag.
 */

const FIXTURES = join(__dirname, "../../../tests/fixtures/audit/mcp");
const TITLE = "runs in a container with weakened isolation";

async function weakened(dir: string) {
  const result = await scan({ path: join(FIXTURES, dir), home: "/nonexistent-home" });
  expect(result.complete).toBe(true);
  return result.findings.filter((f) => f.ruleId === "NIV-007" && f.title.includes(TITLE));
}

function detailOf(command: string, args: string[]): string | undefined {
  const data = { mcpServers: { s: { command, args } } };
  const doc: ParsedDocument = {
    source: { displayPath: ".mcp.json", kind: "claude-code-mcp", label: "test", scope: "project" },
    data,
    text: JSON.stringify(data),
  };
  return riskyLaunch([doc]).find((f) => f.title.includes(TITLE))?.detail;
}

describe("probe fixture", () => {
  it("reports every server of the fixture, with what was found", async () => {
    const found = await weakened("docker-flags-weak");
    const detail = Object.fromEntries(found.map((f) => [f.server, f.description]));
    expect(Object.keys(detail).sort()).toEqual(["ctl", "glued", "run", "sec"]);
    expect(detail.run).toContain("host /var/run mounted");
    expect(detail.sec).toContain("seccomp disabled");
    expect(detail.sec).toContain("host user namespace");
    expect(detail.sec).toContain("host IPC namespace");
    expect(detail.glued).toContain('broad host mount "/"');
    expect(detail.ctl).toContain('broad host mount "/"');
  });

  it("read-only data mounts, hardening options and server arguments after the image are quiet", async () => {
    expect(await weakened("docker-flags-ok")).toEqual([]);
  });
});

describe("option spellings", () => {
  it.each([
    [["run", "--security-opt=apparmor=unconfined", "img:1"], "AppArmor disabled"],
    [["run", "--security-opt", "seccomp:unconfined", "img:1"], "seccomp disabled"],
    [["run", "--security-opt", "label=disable", "img:1"], "SELinux labels disabled"],
    [["run", "--security-opt", "systempaths=unconfined", "img:1"], "/proc and /sys paths unmasked"],
    [["run", "--userns", "host", "img:1"], "host user namespace"],
    [["run", "--ipc", "host", "img:1"], "host IPC namespace"],
    [["run", "-v", "/run:/run", "img:1"], "host /run mounted"],
    [["run", "-v", "/run/podman/podman.sock:/s", "img:1"], "container runtime socket mounted"],
    [["run", "-v/var/run/docker.sock:/var/run/docker.sock", "img:1"], "Docker socket mounted"],
    [["container", "run", "--ipc=host", "img:1"], "host IPC namespace"],
  ])("docker %j", (args, expected) => {
    expect(detailOf("docker", args)).toContain(expected);
  });

  it("podman and nerdctl, also behind env", () => {
    expect(detailOf("podman", ["run", "--ipc=host", "img:1"])).toContain("host IPC namespace");
    expect(detailOf("nerdctl", ["run", "-v", "/:/host", "img:1"])).toContain("broad host mount");
    expect(detailOf("env", ["docker", "run", "--userns=host", "img:1"])).toContain(
      "host user namespace",
    );
  });

  it.each([
    [["run", "--security-opt", "no-new-privileges:true", "img:1"]],
    [["run", "--security-opt", "seccomp=/etc/docker/seccomp.json", "img:1"]],
    [["run", "--ipc=shareable", "--userns=keep-id", "img:1"]],
    [["run", "-v", "/var/run/app:/data", "img:1"]],
    [["run", "-v", "/run/user/1000/app:/data:ro", "img:1"]],
    [["run", "img:1", "--ipc=host", "--security-opt", "seccomp=unconfined"]],
    [["ps", "--ipc=host"]],
  ])("docker %j is not reported", (args) => {
    expect(detailOf("docker", args)).toBeUndefined();
  });
});
