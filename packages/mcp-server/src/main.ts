#!/usr/bin/env node
import { StdioServerTransport } from "@modelcontextprotocol/server/stdio";
import { createServer } from "./server";

// stdio only. stdout carries the protocol, so nothing else may be written to it.
const server = createServer(process.cwd());
await server.connect(new StdioServerTransport());
