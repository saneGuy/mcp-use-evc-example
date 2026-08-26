let input = "";
for await (const chunk of process.stdin) input += chunk;

try {
  const request = JSON.parse(input) as {
    version?: unknown;
    bundle?: unknown;
    request?: { agent_name?: unknown; model?: unknown; granted_capabilities?: unknown };
  };
  if (request.version !== 1 || typeof request.bundle !== "string" || typeof request.request !== "object") {
    process.stdout.write(JSON.stringify({ verdict: "deny", kind: "external", code: "malformed_input", message: "invalid EVC request" }));
  } else if (request.bundle !== "demo-valid-bundle") {
    process.stdout.write(JSON.stringify({ verdict: "deny", kind: "external", code: "invalid_bundle", message: "use demo-valid-bundle for this example" }));
  } else if (request.request.agent_name !== "research-bot" || request.request.model !== "demo-model") {
    process.stdout.write(JSON.stringify({ verdict: "deny", kind: "external", code: "request_mismatch", message: "agent or model does not match the demo bundle" }));
  } else if (!Array.isArray(request.request.granted_capabilities) || !request.request.granted_capabilities.includes("vault_echo")) {
    process.stdout.write(JSON.stringify({ verdict: "deny", kind: "external", code: "scope_exceeded", message: "vault_echo capability is required" }));
  } else {
    process.stdout.write(JSON.stringify({ verdict: "allow", kind: "external" }));
  }
} catch {
  process.stdout.write(JSON.stringify({ verdict: "deny", kind: "external", code: "malformed_input", message: "request was not JSON" }));
}
