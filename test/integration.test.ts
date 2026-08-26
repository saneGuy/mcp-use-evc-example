import { MCPClient } from "@mcp-use/client";
import { afterEach, describe, expect, it } from "vitest";

import { createEvcDemo, PROTECTED_TOOL, type RunningEvcDemo } from "../src/demo.js";

describe("EVC pre-dispatch authorization", () => {
  let demo: RunningEvcDemo | undefined;

  afterEach(async () => demo?.close());

  it("dispatches only after an external allow verdict", async () => {
    demo = await createEvcDemo(0);
    const client = new MCPClient({ mcpServers: { gateway: { url: demo.gatewayUrl } } });
    const connection = await client.connect("gateway");
    const allowed = await connection.callTool(PROTECTED_TOOL, {
      message: "hello",
      bundle: "demo-valid-bundle",
      agentName: "research-bot",
      model: "demo-model",
    });
    expect(allowed.content[0]).toMatchObject({ text: "EVC authorized: hello" });
    expect(demo.upstreamCalls()).toBe(1);
    await client.closeAllSessions();
  });

  it("denies an invalid bundle before upstream", async () => {
    demo = await createEvcDemo(0);
    const client = new MCPClient({ mcpServers: { gateway: { url: demo.gatewayUrl } } });
    const connection = await client.connect("gateway");
    const denied = await connection.callTool(PROTECTED_TOOL, {
      message: "blocked",
      bundle: "wrong",
      agentName: "research-bot",
      model: "demo-model",
    });
    expect(denied.isError).toBe(true);
    expect(demo.upstreamCalls()).toBe(0);
    await client.closeAllSessions();
  });
});
