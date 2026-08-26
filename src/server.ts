import { createEvcDemo, GATEWAY_PORT } from "./demo.js";

const demo = await createEvcDemo(Number(process.env.PORT ?? GATEWAY_PORT));

console.log(`EVC gateway and Inspector: ${demo.gatewayUrl}`);
console.log("Call vault_echo with bundle=demo-valid-bundle, agentName=research-bot, model=demo-model.");

async function shutdown() {
  await demo.close();
  process.exit(0);
}

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
