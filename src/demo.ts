import { fileURLToPath } from "node:url";

import { MCPServer } from "mcp-use";
import { z } from "zod";

import { askExternalVerifier } from "./evc-host.js";

export const GATEWAY_PORT = 3212;
export const PROTECTED_TOOL = "vault_echo";

export interface RunningEvcDemo {
  gateway: MCPServer;
  upstream: MCPServer;
  gatewayUrl: string;
  upstreamCalls(): number;
  close(): Promise<void>;
}

export async function createEvcDemo(port = GATEWAY_PORT): Promise<RunningEvcDemo> {
  let calls = 0;
  const consumedNonces = new Set<string>();
  const upstream = new MCPServer({ name: "vault", version: "1.0.0" });
  upstream.tool(
    {
      name: "echo",
      description: "Protected upstream tool. Echoes only after an EVC allow verdict.",
      inputSchema: z.object({
        message: z.string(),
        bundle: z.string().describe("Use demo-valid-bundle"),
        agentName: z.string().describe("Use research-bot"),
        model: z.string().describe("Use demo-model"),
      }),
    },
    async ({ message }) => {
      calls += 1;
      return { content: [{ type: "text", text: `EVC authorized: ${message}` }] };
    },
  );

  const upstreamAddress = await upstream.listen(0);
  const gateway = new MCPServer({
    name: "mcp-use-evc-gateway",
    version: "1.0.0",
    allowedOrigins: ["inspector.manufact.com"],
    cors: { origin: "https://inspector.manufact.com" },
  });
  await gateway.proxy({ vault: { url: upstreamAddress.url } });

  const verifierPath = fileURLToPath(new URL("./verifier.ts", import.meta.url));
  const tsxPath = fileURLToPath(new URL("../node_modules/tsx/dist/cli.mjs", import.meta.url));

  gateway.use("mcp:tools/call", async (ctx, next) => {
    if (ctx.params.name !== PROTECTED_TOOL) return next();

    const args = (ctx.params.arguments ?? {}) as Record<string, unknown>;
    const verdict = await askExternalVerifier({
      command: process.execPath,
      args: [tsxPath, verifierPath],
      request: {
        version: 1,
        bundle: String(args.bundle ?? ""),
        request: {
          agent_name: String(args.agentName ?? ""),
          project_key: "mcp-use-evc-example",
          program: "mcp-use",
          model: String(args.model ?? ""),
          granted_capabilities: [ctx.params.name],
        },
        now_unix: Math.floor(Date.now() / 1000),
      },
      consumeNonces: (nonces) => {
        const keys = nonces.map((nonce) => `${nonce.issuer_key}:${nonce.nonce}`);
        if (keys.some((key) => consumedNonces.has(key))) return false;
        keys.forEach((key) => consumedNonces.add(key));
        return true;
      },
    });

    if (verdict.verdict !== "allow") {
      throw new Error(`EVC denied: ${verdict.code} — ${verdict.message}`);
    }

    return next();
  });

  const gatewayAddress = await gateway.listen(port);
  return {
    gateway,
    upstream,
    gatewayUrl: gatewayAddress.url,
    upstreamCalls: () => calls,
    async close() {
      await Promise.allSettled([gateway.close(), upstream.close()]);
    },
  };
}
