import crypto from "node:crypto";
import express, { Request, Response, NextFunction } from "express";
import { format } from "date-fns";

const app = express();
app.use(express.json());

// =====================
// CONFIG
// =====================

// MY_APP assistant's secret key — used to verify signatures
// Replace with the actual secret_key from your seeded assistant
const SECRET_KEY = "sk_74157568afe455ffef393ad3613";

// =====================
// DUMMY DATA
// =====================

const users: Array<{
  id: string;
  name: string;
  email: string;
  role: string;
  joinedAt: string;
}> = [
  {
    id: "1",
    name: "Alice Johnson",
    email: "alice@example.com",
    role: "admin",
    joinedAt: "2024-01-15",
  },
  {
    id: "2",
    name: "Bob Smith",
    email: "bob@example.com",
    role: "user",
    joinedAt: "2024-03-22",
  },
  {
    id: "3",
    name: "Charlie Brown",
    email: "charlie@example.com",
    role: "user",
    joinedAt: "2024-06-10",
  },
];

const ordersByUser: Record<
  string,
  Array<{ id: string; total: number; status: string }>
> = {
  "1": [
    { id: "ord-101", total: 59.99, status: "completed" },
    { id: "ord-102", total: 129.0, status: "pending" },
  ],
  "2": [
    { id: "ord-201", total: 24.5, status: "completed" },
    { id: "ord-202", total: 89.99, status: "cancelled" },
    { id: "ord-203", total: 199.0, status: "pending" },
  ],
};

// Token -> tenantUserId mapping
// MY_APP backend calls /auth with tenantUserId, we return a token, then tools get called with that token as Bearer
const tokenMap: Record<string, string> = {};

// tenantUserId -> local user mapping (simulates tenant's user DB)
const tenantUserToLocalUser: Record<string, string> = {
  dawid123: "1", // dawid123 maps to Alice
  "user-2": "2", // user-2 maps to Bob
};

const documents = [
  {
    id: "doc-1",
    title: "Getting Started Guide",
    content: "This guide helps you get started with our platform.",
    score: 0.95,
  },
  {
    id: "doc-2",
    title: "API Reference",
    content: "Complete API reference documentation.",
    score: 0.87,
  },
  {
    id: "doc-3",
    title: "Troubleshooting FAQ",
    content: "Common issues and their solutions.",
    score: 0.72,
  },
];

// =====================
// HELPERS
// =====================

function hmacSha256(data: string, secret: string): string {
  return crypto.createHmac("sha256", secret).update(data).digest("hex");
}

function log(method: string, path: string, extra?: string) {
  const ts = new Date().toISOString().slice(11, 19);
  console.log(`[${ts}] ${method} ${path}${extra ? ` — ${extra}` : ""}`);
}

// =====================
// MIDDLEWARE: Request logger
// =====================

app.use((req: Request, _res: Response, next: NextFunction) => {
  const auth = req.headers.authorization;
  const apiKey = req.headers["x-api-key"] as string | undefined;
  const signature = req.headers["x-my-app-signature"] as string | undefined;
  const token = auth?.replace("Bearer ", "");
  const userId = token && tokenMap[token] ? tokenMap[token] : undefined;
  const authInfo = userId
    ? `user=${userId}`
    : apiKey
      ? `apiKey=${apiKey}`
      : token
        ? `token=${token} (unknown)`
        : signature
          ? "signature"
          : "no auth";
  log(req.method, req.path, authInfo);

  // Log all custom headers
  const customHeaders = Object.entries(req.headers)
    .filter(([k]) => k.startsWith("x-") || k === "authorization")
    .map(([k, v]) => `    ${k}: ${v}`)
    .join("\n");
  if (customHeaders) console.log("  headers:\n" + customHeaders);

  // Log body for POST/PUT/PATCH
  if (
    ["POST", "PUT", "PATCH"].includes(req.method) &&
    req.body &&
    Object.keys(req.body).length > 0
  ) {
    console.log(
      "  body:",
      JSON.stringify(req.body, null, 2)
        .split("\n")
        .map((l, i) => (i === 0 ? l : "  " + l))
        .join("\n"),
    );
  }

  // Log query params
  const query = Object.entries(req.query);
  if (query.length > 0) {
    console.log("  query:", Object.fromEntries(query));
  }
  next();
});

// =====================
// MY_APP AUTH ENDPOINTS
// =====================

// POST /auth — MY_APP backend calls this to get a token for a tenant user
// Body: { userId (tenantUserId), timestamp }
// Header: x-my-app-signature = HMAC-SHA256(JSON.stringify(body), secretKey)
// Response: { token, expiresAt }
app.post("/auth", (req: Request, res: Response) => {
  const signature = req.headers["x-my-app-signature"] as string | undefined;
  const { userId } = req.body;

  if (!signature) {
    console.log("  ✗ Missing x-my-app-signature header");
    res.status(401).json({ error: "Missing signature" });
    return;
  }

  const expectedSignature = hmacSha256(JSON.stringify(req.body), SECRET_KEY);

  if (signature !== expectedSignature) {
    console.log("  ✗ Invalid signature");
    console.log(`    Expected: ${expectedSignature}`);
    console.log(`    Got:      ${signature}`);
    res.status(401).json({ error: "Invalid signature" });
    return;
  }

  // Map tenantUserId to a local user
  const localUserId = tenantUserToLocalUser[userId];
  const token = `token-${userId}`;
  tokenMap[token] = localUserId || userId;

  const expiresAt = new Date(Date.now() + 60 * 60 * 1000).toISOString();

  console.log(
    `  ✓ Issued token "${token}" for tenantUser=${userId} → localUser=${localUserId || "unknown"}`,
  );

  res.json({ token, expiresAt });
});

// POST /revoke — MY_APP backend calls this to revoke a token
app.post("/revoke", (req: Request, res: Response) => {
  const { token } = req.body;

  if (token && tokenMap[token]) {
    delete tokenMap[token];
    console.log(`  ✓ Revoked token "${token}"`);
  }

  res.json({ success: true });
});

// =====================
// CUSTOM HTTP TOOL ENDPOINTS
// =====================

// GET /users — MY_APP_AUTH (Bearer token)
app.get("/users", (req: Request, res: Response) => {
  const auth = req.headers.authorization;
  const token = auth?.replace("Bearer ", "");

  if (!token || !tokenMap[token]) {
    console.log(`  ✗ Invalid or missing Bearer token: ${token}`);
    res.status(401).json({ error: "Unauthorized" });
    return;
  }

  const userId = tokenMap[token];
  const limit = parseInt(req.query.limit as string) || users.length;
  const offset = parseInt(req.query.offset as string) || 0;

  console.log(`  ✓ User ${userId}, limit=${limit}, offset=${offset}`);

  res.json({ users: users.slice(offset, offset + limit) });
});

// POST /users — MY_APP_AUTH (Bearer token)
app.post("/users", (req: Request, res: Response) => {
  const auth = req.headers.authorization;
  const token = auth?.replace("Bearer ", "");

  if (!token || !tokenMap[token]) {
    res.status(401).json({ error: "Unauthorized" });
    return;
  }

  const { name, email } = req.body;
  const newUser = {
    id: String(users.length + 1),
    name,
    email,
    role: "user",
    joinedAt: new Date().toISOString().slice(0, 10),
  };
  users.push(newUser);

  console.log(`  ✓ Created user: ${JSON.stringify(newUser)}`);

  res.json(newUser);
});

// GET /orders — MY_APP_AUTH (Bearer token from /auth)
app.get("/orders", (req: Request, res: Response) => {
  const auth = req.headers.authorization;
  const token = auth?.replace("Bearer ", "");

  if (!token || !tokenMap[token]) {
    console.log(`  ✗ Invalid or missing Bearer token: ${token}`);
    res.status(401).json({ error: "Unauthorized" });
    return;
  }

  const userId = tokenMap[token];
  const status = req.query.status as string | undefined;
  let orders = ordersByUser[userId] || [];

  if (status) {
    orders = orders.filter((o) => o.status === status);
  }

  console.log(`  ✓ User ${userId}, ${orders.length} orders`);

  res.json({ orders });
});

// POST /orders — MY_APP_AUTH
app.post("/orders", (req: Request, res: Response) => {
  const auth = req.headers.authorization;
  const token = auth?.replace("Bearer ", "");

  if (!token || !tokenMap[token]) {
    res.status(401).json({ error: "Unauthorized" });
    return;
  }

  const userId = tokenMap[token];
  const { items, shippingAddress } = req.body;

  const total = (items || []).reduce(
    (sum: number, item: { quantity?: number }) =>
      sum + (item.quantity || 1) * 19.99,
    0,
  );

  const newOrder = {
    id: `ord-${Date.now().toString(36)}`,
    total: Math.round(total * 100) / 100,
    status: "pending",
  };

  if (!ordersByUser[userId]) ordersByUser[userId] = [];
  ordersByUser[userId].push(newOrder);

  console.log(
    `  ✓ Created order for user ${userId}: ${JSON.stringify(newOrder)} (shipping: ${shippingAddress || "N/A"})`,
  );

  res.json(newOrder);
});

// GET /me — MY_APP_AUTH (Bearer token), returns current user's profile
app.get("/me", (req: Request, res: Response) => {
  const auth = req.headers.authorization;
  const token = auth?.replace("Bearer ", "");

  if (!token || !tokenMap[token]) {
    console.log(`  ✗ /me: unauthorized (token=${token})`);
    res.status(401).json({ error: "Unauthorized" });
    return;
  }

  const localUserId = tokenMap[token];
  const user = users.find((u) => u.id === localUserId);

  if (!user) {
    console.log(`  ✗ /me: no local user for id=${localUserId}`);
    res.status(404).json({ error: "User not found" });
    return;
  }

  console.log(`  ✓ /me: localUser=${user.id} (${user.name})`);
  res.json(user);
});

// GET /health — No auth
app.get("/health", (_req: Request, res: Response) => {
  console.log("  ✓ health check OK");
  res.json({ status: "ok" });
});

// GET /stats — API_TOKEN auth (X-API-Key: sk-test-stats-token)
app.get("/stats", (req: Request, res: Response) => {
  const apiKey = req.headers["x-api-key"];

  if (apiKey !== "sk-test-stats-token") {
    console.log(`  ✗ Invalid or missing API key: ${apiKey}`);
    res.status(401).json({ error: "Unauthorized" });
    return;
  }

  console.log("  ✓ stats returned");
  res.json({
    uptime: Math.round(process.uptime()),
    requests: Math.floor(Math.random() * 10000),
    activeUsers: 42,
    avgResponseTime: 123,
  });
});

// =====================
// MCP STATIC (HTTP) — POST /mcp-utils (PUBLIC, no auth)
// Utils MCP: generate_uuid, encrypt_string, get_date
// =====================

app.get("/mcp-utils", (_req: Request, res: Response) => {
  res.json({ status: "ok" });
});

app.post("/mcp-utils", (req: Request, res: Response) => {
  const { method, params } = req.body;
  const mcpResult = (result: object) => ({
    jsonrpc: "2.0" as const,
    id: req.body.id,
    result,
  });

  if (method === "initialize") {
    console.log("  ✓ MCP utils initialize");
    res.json({
      jsonrpc: "2.0",
      id: req.body.id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "my-app-test-mcp-utils", version: "1.0.0" },
      },
    });
    return;
  }

  if (method === "notifications/initialized") {
    console.log("  ✓ notifications/initialized (utils)");
    res.status(200).json({});
    return;
  }

  if (method === "tools/list") {
    console.log("  ✓ MCP utils tools/list");
    res.json(
      mcpResult({
        tools: [
          {
            name: "generate_uuid",
            description: "Generate a random UUID v4",
            inputSchema: { type: "object", properties: {} },
          },
          {
            name: "encrypt_string",
            description:
              "Encrypt a string using Caesar cipher (shifts each letter by 3 positions in the alphabet)",
            inputSchema: {
              type: "object",
              properties: {
                text: { type: "string", description: "The string to encrypt" },
              },
              required: ["text"],
            },
          },
          {
            name: "get_date",
            description:
              "Get the current date formatted according to the given format string (uses date-fns format tokens, e.g. 'yyyy-MM-dd', 'HH:mm:ss', 'PPPP')",
            inputSchema: {
              type: "object",
              properties: {
                format: {
                  type: "string",
                  description:
                    "date-fns format string (e.g. 'yyyy-MM-dd HH:mm:ss')",
                },
              },
              required: ["format"],
            },
          },
        ],
      }),
    );
    return;
  }

  if (method === "tools/call") {
    const toolName = params?.name;
    const args = params?.arguments || {};

    if (toolName === "generate_uuid") {
      const uuid = crypto.randomUUID();
      console.log(`  ✓ generate_uuid → ${uuid}`);
      res.json(
        mcpResult({
          content: [{ type: "text", text: JSON.stringify({ uuid }) }],
        }),
      );
      return;
    }

    if (toolName === "encrypt_string") {
      const text = (args.text as string) || "";
      const shift = 3;
      const encrypted = text.replace(/[a-zA-Z]/g, (ch) => {
        const base = ch >= "a" ? 97 : 65;
        return String.fromCharCode(
          ((ch.charCodeAt(0) - base + shift) % 26) + base,
        );
      });
      console.log(`  ✓ encrypt_string("${text}") → "${encrypted}"`);
      res.json(
        mcpResult({
          content: [
            {
              type: "text",
              text: JSON.stringify({
                original: text,
                encrypted,
                cipher: "caesar",
                shift,
              }),
            },
          ],
        }),
      );
      return;
    }

    if (toolName === "get_date") {
      const fmt = (args.format as string) || "yyyy-MM-dd";
      try {
        const formatted = format(new Date(), fmt);
        console.log(`  ✓ get_date("${fmt}") → "${formatted}"`);
        res.json(
          mcpResult({
            content: [
              {
                type: "text",
                text: JSON.stringify({ format: fmt, date: formatted }),
              },
            ],
          }),
        );
      } catch (err: any) {
        console.log(`  ✗ get_date("${fmt}") error: ${err.message}`);
        res.json(
          mcpResult({
            content: [
              {
                type: "text",
                text: JSON.stringify({ error: err.message }),
                isError: true,
              },
            ],
          }),
        );
      }
      return;
    }

    res.json(
      mcpResult({
        content: [
          {
            type: "text",
            text: JSON.stringify({ error: `Unknown tool: ${toolName}` }),
            isError: true,
          },
        ],
      }),
    );
    return;
  }

  res.status(400).json({ error: `Unknown method: ${method}` });
});

// =====================
// MCP STATIC (HTTP) — POST /mcp
// Receives MCP protocol messages for tools/list and tools/call
// =====================

app.get("/mcp", (_req: Request, res: Response) => {
  res.json({ status: "ok" });
});

app.post("/mcp", (req: Request, res: Response) => {
  const { method, params } = req.body;

  // MY_APP_AUTH — accept Bearer tokens issued by /auth
  const authHeader = req.headers.authorization;
  const token = authHeader?.replace("Bearer ", "");
  const userId = token ? tokenMap[token] : undefined;

  if (!token || !userId) {
    console.log(
      `  ✗ Invalid MCP auth: ${authHeader} (token=${token}, resolved user=${userId})`,
    );
    res.status(401).json({ error: "Unauthorized" });
    return;
  }

  console.log(`  → MCP request from user=${userId}`);

  if (method === "initialize") {
    console.log("  ✓ MCP initialize");
    res.json({
      jsonrpc: "2.0",
      id: req.body.id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "my-app-test-mcp-static", version: "1.0.0" },
      },
    });
    return;
  }

  if (method === "notifications/initialized") {
    console.log("  ✓ notifications/initialized");
    res.status(200).json({});
    return;
  }

  if (method === "tools/list") {
    console.log("  ✓ tools/list");
    res.json({
      jsonrpc: "2.0",
      id: req.body.id,
      result: {
        tools: [
          {
            name: "search_documents",
            description: "Search through indexed documents",
            inputSchema: {
              type: "object",
              properties: {
                query: { type: "string", description: "Search query" },
                limit: { type: "number", description: "Max results" },
              },
              required: ["query"],
            },
          },
          {
            name: "summarize_document",
            description: "Summarize a specific document by ID",
            inputSchema: {
              type: "object",
              properties: {
                documentId: {
                  type: "string",
                  description: "Document ID to summarize",
                },
              },
              required: ["documentId"],
            },
          },
        ],
      },
    });
    return;
  }

  if (method === "tools/call") {
    const toolName = params?.name;
    const args = params?.arguments || {};

    const mcpResult = (result: object) => ({
      jsonrpc: "2.0" as const,
      id: req.body.id,
      result,
    });

    if (toolName === "search_documents") {
      const query = ((args.query as string) || "").toLowerCase();
      const limit = (args.limit as number) || 10;
      const results = documents
        .filter(
          (d) =>
            d.title.toLowerCase().includes(query) ||
            d.content.toLowerCase().includes(query),
        )
        .slice(0, limit)
        .map(({ title, content, score }) => ({
          title,
          snippet: content.slice(0, 100),
          score,
        }));

      console.log(
        `  ✓ search_documents(query="${args.query}") → ${results.length} results`,
      );

      res.json(
        mcpResult({
          content: [{ type: "text", text: JSON.stringify({ results }) }],
        }),
      );
      return;
    }

    if (toolName === "summarize_document") {
      const doc = documents.find((d) => d.id === args.documentId);

      if (!doc) {
        console.log(`  ✗ Document not found: ${args.documentId}`);
        res.json(
          mcpResult({
            content: [
              {
                type: "text",
                text: JSON.stringify({ error: "Document not found" }),
                isError: true,
              },
            ],
          }),
        );
        return;
      }

      console.log(
        `  ✓ summarize_document(id="${args.documentId}") → "${doc.title}"`,
      );

      res.json(
        mcpResult({
          content: [
            {
              type: "text",
              text: JSON.stringify({
                summary: `Summary of "${doc.title}": ${doc.content}`,
                keyPoints: [
                  "Point 1: Overview",
                  "Point 2: Details",
                  "Point 3: Conclusion",
                ],
              }),
            },
          ],
        }),
      );
      return;
    }

    res.json(
      mcpResult({
        content: [
          {
            type: "text",
            text: JSON.stringify({ error: `Unknown tool: ${toolName}` }),
            isError: true,
          },
        ],
      }),
    );
    return;
  }

  res.status(400).json({ error: `Unknown method: ${method}` });
});

// =====================
// MCP DYNAMIC (SSE)
// SSE protocol: client GETs SSE stream, POSTs messages, server responds via SSE events
// =====================

const sseSessions = new Map<string, Response>();

app.get("/mcp-sse", (req: Request, res: Response) => {
  console.log("  ✓ SSE connection opened");

  res.setHeader("Content-Type", "text/event-stream");
  res.setHeader("Cache-Control", "no-cache");
  res.setHeader("Connection", "keep-alive");

  const sessionId = crypto.randomUUID();
  sseSessions.set(sessionId, res);

  const endpoint = `http://localhost:1234/mcp-sse/message?sessionId=${sessionId}`;
  res.write(`event: endpoint\ndata: ${endpoint}\n\n`);

  req.on("close", () => {
    console.log("  ✗ SSE connection closed");
    sseSessions.delete(sessionId);
  });
});

function sseRespond(sseRes: Response, data: object) {
  sseRes.write(`event: message\ndata: ${JSON.stringify(data)}\n\n`);
}

app.post("/mcp-sse/message", (req: Request, res: Response) => {
  const sessionId = req.query.sessionId as string;
  const sseRes = sseSessions.get(sessionId);

  if (!sseRes) {
    console.log("  ✗ SSE session not found:", sessionId);
    res.status(400).json({ error: "SSE session not found" });
    return;
  }

  const { method, params, id } = req.body;

  if (method === "notifications/initialized") {
    console.log("  ✓ notifications/initialized");
    res.status(202).end();
    return;
  }

  // Accept the POST immediately, send response via SSE
  res.status(202).end();

  if (method === "initialize") {
    console.log("  ✓ MCP initialize");
    sseRespond(sseRes, {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "my-app-test-dynamic-mcp", version: "1.0.0" },
      },
    });
    return;
  }

  if (method === "tools/list") {
    console.log("  ✓ MCP dynamic tools/list");
    sseRespond(sseRes, {
      jsonrpc: "2.0",
      id,
      result: {
        tools: [
          {
            name: "dynamic_weather",
            description:
              "Get current weather for a city (dynamically discovered tool)",
            inputSchema: {
              type: "object",
              properties: {
                city: { type: "string", description: "City name" },
              },
              required: ["city"],
            },
          },
          {
            name: "dynamic_translate",
            description:
              "Translate text to another language (dynamically discovered tool)",
            inputSchema: {
              type: "object",
              properties: {
                text: { type: "string", description: "Text to translate" },
                targetLanguage: {
                  type: "string",
                  description: "Target language code (e.g. 'es', 'fr', 'de')",
                },
              },
              required: ["text", "targetLanguage"],
            },
          },
        ],
      },
    });
    return;
  }

  if (method === "tools/call") {
    const toolName = params?.name;
    const args = params?.arguments || {};

    if (toolName === "dynamic_weather") {
      console.log(`  ✓ dynamic_weather(city="${args.city}")`);
      sseRespond(sseRes, {
        jsonrpc: "2.0",
        id,
        result: {
          content: [
            {
              type: "text",
              text: JSON.stringify({
                city: args.city,
                temperature: Math.round(15 + Math.random() * 20),
                condition: ["sunny", "cloudy", "rainy", "windy"][
                  Math.floor(Math.random() * 4)
                ],
                humidity: Math.round(40 + Math.random() * 40),
              }),
            },
          ],
        },
      });
      return;
    }

    if (toolName === "dynamic_translate") {
      console.log(
        `  ✓ dynamic_translate(text="${args.text}", lang="${args.targetLanguage}")`,
      );
      sseRespond(sseRes, {
        jsonrpc: "2.0",
        id,
        result: {
          content: [
            {
              type: "text",
              text: JSON.stringify({
                original: args.text,
                translated: `[${args.targetLanguage}] ${args.text} (dummy translation)`,
                targetLanguage: args.targetLanguage,
              }),
            },
          ],
        },
      });
      return;
    }

    sseRespond(sseRes, {
      jsonrpc: "2.0",
      id,
      result: {
        content: [
          {
            type: "text",
            text: JSON.stringify({ error: `Unknown tool: ${toolName}` }),
            isError: true,
          },
        ],
      },
    });
    return;
  }

  sseRespond(sseRes, {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Unknown method: ${method}` },
  });
});

// =====================
// MCP DYNAMIC SSE — MY_APP_AUTH (/mcp-sse-auth)
// Bearer token validated on SSE connect and message posts
// Tools: auth_user_notes (CRUD notes per authenticated user)
// =====================

const sseAuthSessions = new Map<string, { res: Response; userId?: string }>();

app.get("/mcp-sse-auth", (req: Request, res: Response) => {
  const auth = req.headers.authorization;
  const token = auth?.replace("Bearer ", "");

  if (!token || !tokenMap[token]) {
    console.log(`  ✗ MCP SSE auth: invalid token ${token}`);
    res.status(401).json({ error: "Unauthorized" });
    return;
  }

  const userId = tokenMap[token];
  console.log(`  ✓ SSE auth connection opened (user=${userId})`);

  res.setHeader("Content-Type", "text/event-stream");
  res.setHeader("Cache-Control", "no-cache");
  res.setHeader("Connection", "keep-alive");

  const sessionId = crypto.randomUUID();
  sseAuthSessions.set(sessionId, { res, userId });

  const endpoint = `http://localhost:1234/mcp-sse-auth/message?sessionId=${sessionId}`;
  res.write(`event: endpoint\ndata: ${endpoint}\n\n`);

  req.on("close", () => {
    console.log(`  ✗ SSE auth connection closed (user=${userId})`);
    sseAuthSessions.delete(sessionId);
  });
});

const userNotes: Record<string, string[]> = {
  "1": ["Buy groceries", "Review PR #42"],
  "2": ["Schedule dentist", "Deploy v2.1"],
};

app.post("/mcp-sse-auth/message", (req: Request, res: Response) => {
  const sessionId = req.query.sessionId as string;
  const session = sseAuthSessions.get(sessionId);

  if (!session) {
    console.log("  ✗ SSE auth session not found:", sessionId);
    res.status(400).json({ error: "SSE session not found" });
    return;
  }

  const { method, params, id } = req.body;

  if (method === "notifications/initialized") {
    console.log("  ✓ notifications/initialized (auth)");
    res.status(202).end();
    return;
  }

  res.status(202).end();

  if (method === "initialize") {
    console.log("  ✓ MCP initialize (auth)");
    sseRespond(session.res, {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "my-app-test-mcp-auth", version: "1.0.0" },
      },
    });
    return;
  }

  if (method === "tools/list") {
    console.log("  ✓ MCP auth tools/list");
    sseRespond(session.res, {
      jsonrpc: "2.0",
      id,
      result: {
        tools: [
          {
            name: "get_my_notes",
            description: "Get all notes for the authenticated user",
            inputSchema: { type: "object", properties: {} },
          },
          {
            name: "add_note",
            description: "Add a note for the authenticated user",
            inputSchema: {
              type: "object",
              properties: {
                text: { type: "string", description: "Note text" },
              },
              required: ["text"],
            },
          },
        ],
      },
    });
    return;
  }

  if (method === "tools/call") {
    const toolName = params?.name;
    const args = params?.arguments || {};
    const userId = session.userId || "unknown";

    if (toolName === "get_my_notes") {
      const notes = userNotes[userId] || [];
      console.log(`  ✓ get_my_notes(user=${userId}) → ${notes.length} notes`);
      sseRespond(session.res, {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify({ notes, userId }) }],
        },
      });
      return;
    }

    if (toolName === "add_note") {
      if (!userNotes[userId]) userNotes[userId] = [];
      userNotes[userId].push(args.text);
      console.log(`  ✓ add_note(user=${userId}, text="${args.text}")`);
      sseRespond(session.res, {
        jsonrpc: "2.0",
        id,
        result: {
          content: [
            {
              type: "text",
              text: JSON.stringify({
                success: true,
                note: args.text,
                totalNotes: userNotes[userId].length,
              }),
            },
          ],
        },
      });
      return;
    }

    sseRespond(session.res, {
      jsonrpc: "2.0",
      id,
      result: {
        content: [
          {
            type: "text",
            text: JSON.stringify({ error: `Unknown tool: ${toolName}` }),
            isError: true,
          },
        ],
      },
    });
    return;
  }

  sseRespond(session.res, {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Unknown method: ${method}` },
  });
});

// =====================
// MCP DYNAMIC SSE — API_TOKEN (/mcp-sse-apikey)
// X-API-Key validated on SSE connect
// Tools: get_server_config, get_server_logs
// =====================

const sseApiKeySessions = new Map<string, Response>();

app.get("/mcp-sse-apikey", (req: Request, res: Response) => {
  const apiKey = req.headers["x-api-key"];

  if (apiKey !== "sk-test-mcp-token") {
    console.log(`  ✗ MCP SSE apikey: invalid key ${apiKey}`);
    res.status(401).json({ error: "Unauthorized" });
    return;
  }

  console.log("  ✓ SSE apikey connection opened");

  res.setHeader("Content-Type", "text/event-stream");
  res.setHeader("Cache-Control", "no-cache");
  res.setHeader("Connection", "keep-alive");

  const sessionId = crypto.randomUUID();
  sseApiKeySessions.set(sessionId, res);

  const endpoint = `http://localhost:1234/mcp-sse-apikey/message?sessionId=${sessionId}`;
  res.write(`event: endpoint\ndata: ${endpoint}\n\n`);

  req.on("close", () => {
    console.log("  ✗ SSE apikey connection closed");
    sseApiKeySessions.delete(sessionId);
  });
});

app.post("/mcp-sse-apikey/message", (req: Request, res: Response) => {
  const sessionId = req.query.sessionId as string;
  const sseRes = sseApiKeySessions.get(sessionId);

  if (!sseRes) {
    console.log("  ✗ SSE apikey session not found:", sessionId);
    res.status(400).json({ error: "SSE session not found" });
    return;
  }

  const { method, params, id } = req.body;

  if (method === "notifications/initialized") {
    console.log("  ✓ notifications/initialized (apikey)");
    res.status(202).end();
    return;
  }

  res.status(202).end();

  if (method === "initialize") {
    console.log("  ✓ MCP initialize (apikey)");
    sseRespond(sseRes, {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "my-app-test-mcp-apikey", version: "1.0.0" },
      },
    });
    return;
  }

  if (method === "tools/list") {
    console.log("  ✓ MCP apikey tools/list");
    sseRespond(sseRes, {
      jsonrpc: "2.0",
      id,
      result: {
        tools: [
          {
            name: "get_server_config",
            description: "Get current server configuration",
            inputSchema: { type: "object", properties: {} },
          },
          {
            name: "get_server_logs",
            description: "Get recent server logs",
            inputSchema: {
              type: "object",
              properties: {
                level: {
                  type: "string",
                  enum: ["info", "warn", "error"],
                  description: "Log level filter",
                },
                limit: { type: "number", description: "Max log entries" },
              },
            },
          },
        ],
      },
    });
    return;
  }

  if (method === "tools/call") {
    const toolName = params?.name;
    const args = params?.arguments || {};

    if (toolName === "get_server_config") {
      console.log("  ✓ get_server_config");
      sseRespond(sseRes, {
        jsonrpc: "2.0",
        id,
        result: {
          content: [
            {
              type: "text",
              text: JSON.stringify({
                environment: "production",
                version: "2.4.1",
                region: "eu-west-1",
                maxConnections: 100,
                cacheEnabled: true,
              }),
            },
          ],
        },
      });
      return;
    }

    if (toolName === "get_server_logs") {
      const level = args.level || "info";
      const limit = args.limit || 5;
      const levels = ["info", "warn", "error"];
      const messages = [
        "Request processed successfully",
        "Cache miss for key user:123",
        "Connection pool at 80% capacity",
        "Slow query detected (>500ms)",
        "Rate limit exceeded for IP 192.168.1.1",
        "SSL certificate expires in 30 days",
        "Memory usage at 75%",
      ];

      const logs = Array.from({ length: limit }, (_, i) => ({
        timestamp: new Date(Date.now() - i * 60000).toISOString(),
        level: level === "info" ? levels[Math.floor(Math.random() * 3)] : level,
        message: messages[Math.floor(Math.random() * messages.length)],
      }));

      console.log(`  ✓ get_server_logs(level=${level}, limit=${limit})`);
      sseRespond(sseRes, {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify({ logs }) }],
        },
      });
      return;
    }

    sseRespond(sseRes, {
      jsonrpc: "2.0",
      id,
      result: {
        content: [
          {
            type: "text",
            text: JSON.stringify({ error: `Unknown tool: ${toolName}` }),
            isError: true,
          },
        ],
      },
    });
    return;
  }

  sseRespond(sseRes, {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Unknown method: ${method}` },
  });
});

// =====================
// START
// =====================

app.listen(1234, () => {
  console.log("\n🚀 MY_APP Test Server running on http://localhost:1234\n");
  console.log("Endpoints:");
  console.log("  POST /auth                   — MY_APP auth (issue token)");
  console.log("  POST /revoke                 — MY_APP auth (revoke token)");
  console.log("");
  console.log("  HTTP Tools:");
  console.log("  GET  /health                 — No auth");
  console.log("  GET  /stats                  — API_TOKEN (X-API-Key)");
  console.log("  GET  /users                  — MY_APP_AUTH (Bearer)");
  console.log("  POST /users                  — MY_APP_AUTH (Bearer)");
  console.log("  GET  /orders                 — MY_APP_AUTH (Bearer)");
  console.log("  POST /orders                 — MY_APP_AUTH (Bearer)");
  console.log("  GET  /me                     — MY_APP_AUTH (Bearer)");
  console.log("");
  console.log("  MCP Static (HTTP):");
  console.log("  POST /mcp-utils              — No auth (public utils)");
  console.log("  POST /mcp                    — MY_APP_AUTH (Bearer)");
  console.log("");
  console.log("  MCP Dynamic (SSE):");
  console.log("  GET  /mcp-sse                — No auth");
  console.log("  GET  /mcp-sse-auth           — MY_APP_AUTH (Bearer)");
  console.log("  GET  /mcp-sse-apikey         — API_TOKEN (X-API-Key)");
  console.log(`\n⚠️  SECRET_KEY = "${SECRET_KEY}"`);
});
