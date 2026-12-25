import { expect, it } from "vitest";
import { startApp } from "./test-app.ts";

it("records who was refused for want of a role, whether the product or the shared sign-in refused", async () => {
  const app = await startApp({ version: "1.2.3" });
  const actor = { name: "API token reader", role: "viewer" as const, mfa: false };
  app.access.recordRefusal(actor, "POST", "/api/v1/nope", "10.0.0.1");
  for (let i = 0; i < 80; i++) app.access.recordRefusal({ ...actor, name: "API token loop" }, "POST", "/api/v1/nope");
  const rows = app.db.prepare("SELECT actor, action, target, result, detail FROM audit WHERE action = 'auth.refused'").all() as Array<Record<string, string>>;
  expect(rows[0]).toEqual({ actor: "API token reader", action: "auth.refused", target: "POST /api/v1/nope", result: "denied", detail: "from 10.0.0.1" });
  expect(rows.filter((r) => r.actor === "API token loop")).toHaveLength(60);
  await app.close();
});

it("records a refused request, from this product's routes and from the sign-in routes", async () => {
  const app = await startApp({ version: "1.2.3" });
  const p = await app.people();
  expect((await p.eng.post("/api/v1/servers", { name: "x" })).status).toBe(403);
  expect((await p.eng.post("/api/v1/auth/tokens", { name: "x" })).status).toBe(403);
  const rows = app.db.prepare("SELECT target FROM audit WHERE action = 'auth.refused' ORDER BY id").all() as Array<{ target: string }>;
  expect(rows.map((r) => r.target)).toEqual(["POST /api/v1/servers", "POST /api/v1/auth/tokens"]);
  await app.close();
});
