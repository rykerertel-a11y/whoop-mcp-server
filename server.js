// Whoop MCP Server
// Exposes Whoop health data (recovery, sleep, workouts, cycles, profile)
// to Claude via a remote MCP server (Streamable HTTP).
//
// Required environment variables (set in Render dashboard):
//   WHOOP_CLIENT_ID      - from Whoop developer dashboard
//   WHOOP_CLIENT_SECRET  - from Whoop developer dashboard
//   MCP_SECRET           - any long random string you invent; protects your MCP endpoint
//   BASE_URL             - your Render URL, e.g. https://whoop-mcp-server.onrender.com
//   WHOOP_REFRESH_TOKEN  - (set after first /auth login) bootstrap refresh token

import express from "express";
import crypto from "node:crypto";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";

const {
  WHOOP_CLIENT_ID,
  WHOOP_CLIENT_SECRET,
  MCP_SECRET,
  BASE_URL,
  WHOOP_REFRESH_TOKEN,
  PORT = 3000,
} = process.env;

const AUTH_URL = "https://api.prod.whoop.com/oauth/oauth2/auth";
const TOKEN_URL = "https://api.prod.whoop.com/oauth/oauth2/token";
const API_BASE = "https://api.prod.whoop.com/developer/v2";
const SCOPES =
  "read:recovery read:sleep read:workout read:cycles read:profile read:body_measurement offline";

const tokens = {
  accessToken: null,
  refreshToken: WHOOP_REFRESH_TOKEN || null,
  expiresAt: 0,
};

async function tokenRequest(params) {
  const res = await fetch(TOKEN_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(params),
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(
      `Whoop token endpoint error ${res.status}: ${JSON.stringify(body)}`
    );
  }
  return body;
}

function storeTokens(body) {
  tokens.accessToken = body.access_token;
  if (body.refresh_token) tokens.refreshToken = body.refresh_token;
  tokens.expiresAt = Date.now() + (body.expires_in - 60) * 1000;
}

async function getAccessToken() {
  if (tokens.accessToken && Date.now() < tokens.expiresAt) {
    return tokens.accessToken;
  }
  if (!tokens.refreshToken) {
    throw new Error(
      `Not authenticated with Whoop. Open ${BASE_URL}/auth in a browser, log in, then set WHOOP_REFRESH_TOKEN in Render and redeploy.`
    );
  }
  const body = await tokenRequest({
    grant_type: "refresh_token",
    refresh_token: tokens.refreshToken,
    client_id: WHOOP_CLIENT_ID,
    client_secret: WHOOP_CLIENT_SECRET,
    scope: "offline",
  });
  storeTokens(body);
  return tokens.accessToken;
}

async function whoopGet(path, params = {}) {
  const token = await getAccessToken();
  const url = new URL(API_BASE + path);
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== "") url.searchParams.set(k, v);
  }
  const res = await fetch(url, {
    headers: { Authorization: `Bearer ${token}` },
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(`Whoop API ${path} error ${res.status}: ${JSON.stringify(body)}`);
  }
  return body;
}

const rangeSchema = {
  start: z
    .string()
    .optional()
    .describe("ISO 8601 start time, e.g. 2026-07-01T00:00:00.000Z"),
  end: z
    .string()
    .optional()
    .describe("ISO 8601 end time, e.g. 2026-07-10T00:00:00.000Z"),
  limit: z
    .number()
    .int()
    .min(1)
    .max(25)
    .optional()
    .describe("Max records to return (1-25, default 10)"),
};

function asText(data) {
  return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
}

function buildServer() {
  const server = new McpServer({ name: "whoop", version: "1.0.0" });

  server.tool(
    "get_profile",
    "Get the Whoop user's basic profile (name, email, user id).",
    {},
    async () => asText(await whoopGet("/user/profile/basic"))
  );

  server.tool(
    "get_body_measurement",
    "Get the user's body measurements (height, weight, max heart rate).",
    {},
    async () => asText(await whoopGet("/user/measurement/body"))
  );

  server.tool(
    "get_recovery",
    "Get Whoop recovery records (recovery score, HRV, resting heart rate, SpO2, skin temp). Sorted newest first.",
    rangeSchema,
    async ({ start, end, limit }) =>
      asText(await whoopGet("/recovery", { start, end, limit: limit ?? 10 }))
  );

  server.tool(
    "get_sleep",
    "Get Whoop sleep records (sleep performance, stages, duration, respiratory rate, sleep debt). Sorted newest first.",
    rangeSchema,
    async ({ start, end, limit }) =>
      asText(
        await whoopGet("/activity/sleep", { start, end, limit: limit ?? 10 })
      )
  );

  server.tool(
    "get_workouts",
    "Get Whoop workout records (strain, sport, heart rate zones, calories). Sorted newest first.",
    rangeSchema,
    async ({ start, end, limit }) =>
      asText(
        await whoopGet("/activity/workout", { start, end, limit: limit ?? 10 })
      )
  );

  server.tool(
    "get_cycles",
    "Get Whoop physiological cycles (day strain, average heart rate, kilojoules). Sorted newest first.",
    rangeSchema,
    async ({ start, end, limit }) =>
      asText(await whoopGet("/cycle", { start, end, limit: limit ?? 10 }))
  );

  return server;
}

const app = express();
app.use(express.json());

app.get("/", (_req, res) => {
  res
    .type("text/plain")
    .send("Whoop MCP server is running. MCP endpoint is protected.");
});

app.get("/auth", (_req, res) => {
  const state = crypto.randomBytes(8).toString("hex");
  const url = new URL(AUTH_URL);
  url.searchParams.set("client_id", WHOOP_CLIENT_ID);
  url.searchParams.set("redirect_uri", `${BASE_URL}/callback`);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", SCOPES);
  url.searchParams.set("state", state);
  res.redirect(url.toString());
});

app.get("/callback", async (req, res) => {
  try {
    const { code } = req.query;
    if (!code) return res.status(400).send("Missing ?code from Whoop.");
    const body = await tokenRequest({
      grant_type: "authorization_code",
      code,
      client_id: WHOOP_CLIENT_ID,
      client_secret: WHOOP_CLIENT_SECRET,
      redirect_uri: `${BASE_URL}/callback`,
    });
    storeTokens(body);
    res.type("html").send(`
      <h1>Whoop connected.</h1>
      <p>Copy this refresh token into your Render environment variable
      <code>WHOOP_REFRESH_TOKEN</code>, then redeploy, so the connection
      survives server restarts:</p>
      <pre style="background:#eee;padding:12px;word-break:break-all;">${tokens.refreshToken}</pre>
      <p>You can close this tab afterwards.</p>
    `);
  } catch (err) {
    res.status(500).type("text/plain").send(String(err));
  }
});

app.get("/token-status/:secret", (req, res) => {
  if (req.params.secret !== MCP_SECRET) return res.status(404).end();
  res.json({
    authenticated: Boolean(tokens.refreshToken),
    accessTokenValid: Date.now() < tokens.expiresAt,
    currentRefreshToken: tokens.refreshToken,
  });
});

app.post("/mcp/:secret", async (req, res) => {
  if (req.params.secret !== MCP_SECRET) return res.status(404).end();
  try {
    const server = buildServer();
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
    });
    res.on("close", () => {
      transport.close();
      server.close();
    });
    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
  } catch (err) {
    if (!res.headersSent) {
      res.status(500).json({
        jsonrpc: "2.0",
        error: { code: -32603, message: String(err) },
        id: null,
      });
    }
  }
});

app.get("/mcp/:secret", (req, res) => {
  if (req.params.secret !== MCP_SECRET) return res.status(404).end();
  res.status(405).json({
    jsonrpc: "2.0",
    error: { code: -32000, message: "Method not allowed." },
    id: null,
  });
});

app.listen(PORT, () => {
  console.log(`Whoop MCP server listening on port ${PORT}`);
});
