import { describe, expect, it } from "vitest";
import { n8nSecrets } from "../src/rules/n8n";
import { n8nDoc } from "./audit-n8n-helpers";

/**
 * Seeded-fault recall test, 10 Dec 2026 (docs/research/recall-2026-12-10.md, hole 4, variant K13):
 * a literal key inside an n8n JSON body in expression mode ("={ … {{ }} … }"). Values are made up.
 */

const KEY = "Qm7vT2xLp9RwZ4kHc8NbJ3sFy6Ud1EaG";

function bodyDoc(jsonBody: string) {
  return n8nDoc(
    JSON.stringify({
      name: "t",
      nodes: [
        {
          name: "Call API",
          type: "n8n-nodes-base.httpRequest",
          parameters: {
            method: "POST",
            url: "https://api.example.com/v1",
            sendBody: true,
            specifyBody: "json",
            jsonBody,
          },
        },
      ],
      connections: {},
    }),
  );
}
const found = (jsonBody: string) => n8nSecrets([bodyDoc(jsonBody)]).map((f) => f.title);

describe("NIV-011: literal keys in an expression-mode JSON body", () => {
  it("reports a literal api_key next to an expression", () => {
    expect(found(`={\n  "api_key": "${KEY}",\n  "email": "{{ $json.email }}"\n}`)).toEqual([
      'Literal credential in n8n node "Call API" (api_key)',
    ]);
  });
  it("reads a body with an unquoted expression and quotes inside expressions", () => {
    expect(
      found(
        `={ "count": {{ $json["n"] }}, "token": "${KEY}", "q": "{{ $('Form').item.json["q"] }}" }`,
      ),
    ).toEqual(['Literal credential in n8n node "Call API" (token)']);
  });
  it("stays quiet on placeholders and expression values", () => {
    expect(found(`={ "api_key": "YOUR_API_KEY", "email": "{{ $json.email }}" }`)).toEqual([]);
    expect(found(`={ "api_key": "{{ $env.API_KEY }}", "email": "{{ $json.email }}" }`)).toEqual([]);
    expect(found(`={ "api_key": "<your-key-here>", "id": "{{ $json.id }}" }`)).toEqual([]);
    expect(found(`={ "model": "gpt-4o-mini", "prompt": "{{ $json.text }}" }`)).toEqual([]);
  });
  it("stays quiet on text that is not JSON", () => {
    expect(found(`={{ $json.body }}`)).toEqual([]);
    expect(found(`={ "api_key": "${KEY}", "email": "{{ $json.email }}"`)).toEqual([]);
  });
});
