export * from "./types";
export * from "./redact";
export * from "./ids";
export * from "./schema";
export * from "./fingerprint";

export const REPORT_SCHEMA_VERSION = "1.0";
export const BRAND = {
  name: "NIVORYN",
  tagline: "Every AI action must earn permission.",
  principle: "An AI may be arbitrarily intelligent, but it must never be arbitrarily authorized.",
} as const;
export * from "./text";
export * from "./plain-summary";
