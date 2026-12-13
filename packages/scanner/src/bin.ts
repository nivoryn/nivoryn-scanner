#!/usr/bin/env node
import { brokenPipes, guardBrokenPipe, runCli } from "./cli";

// A reader that stops early (`nivoryn scan | head`) is not an error: stop writing, keep the exit code.
guardBrokenPipe(process.stdout, () => {
  brokenPipes.stdout = true;
});
guardBrokenPipe(process.stderr, () => {
  brokenPipes.stderr = true;
});

runCli(process.argv.slice(2)).then((code) => {
  process.exitCode = code;
});
