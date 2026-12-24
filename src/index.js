import { DurableObject } from "cloudflare:workers";
import { securityHeaders, rateLimit } from "./security-shield.js";

const PORT = 8080;
const KEYS = [
  "CF_ACCOUNT_ID",
  "D1_DATABASE_ID",
  "CF_API_TOKEN",
  "SECRET_KEY",
  "SMTP_HOST",
  "SMTP_USER",
  "SMTP_PASS",
  "AADHAAR_API_URL",
  "AADHAAR_API_KEY",
  "WA_TOKEN",
  "WA_PHONE_ID",
  "WA_API_VERSION",
];

export class ErpContainer extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.env = env;
    this.starting = null;
  }

  async fetch(request) {
    if (!this.starting) {
      this.starting = this.boot().finally(() => {
        this.starting = null;
      });
    }
    await this.starting;

    const url = new URL(request.url);
    url.protocol = "http:";
    const targetRequest = new Request(url.toString(), request);

    return this.ctx.container.getTcpPort(PORT).fetch(targetRequest, {
      redirect: "manual",
    });
  }

  async boot() {
    const container = this.ctx.container;
    if (!container) {
      throw new Error("Container binding is unavailable on this Durable Object");
    }

    if (!container.running) {
      const env = {};
      for (const k of KEYS) {
        if (this.env?.[k]) {
          env[k] = String(this.env[k]);
        }
      }
      await container.start({ env, enableInternet: true });
    }

    await container.setInactivityTimeout(30 * 60 * 1000);

    const port = container.getTcpPort(PORT);
    for (let i = 0; i < 100; i++) {
      try {
        const res = await port.fetch("http://container/", {
          method: "GET",
          signal: AbortSignal.timeout(1500),
        });
        await res.body?.cancel();
        if (res.status < 500) {
          return;
        }
      } catch {
        // Wait for Gunicorn/Flask to bind to port 8080
      }
      await new Promise((resolve) => setTimeout(resolve, 250));
    }

    throw new Error("Flask container did not start within timeout");
  }
}

export default {
  async fetch(request, env) {
    const ip = request.headers.get("cf-connecting-ip") || "unknown";
    const url = new URL(request.url);
    const path = url.pathname;

    const sensitive =
      request.method === "POST" && ["/", "/otp", "/register"].includes(path);
    const limit = sensitive
      ? rateLimit("auth:" + ip, 30)
      : rateLimit("all:" + ip, 600);

    if (!limit.allowed) {
      return new Response("Too many requests. Wait a minute and try again.", {
        status: 429,
        headers: securityHeaders({ "retry-after": "60" }),
      });
    }

    if (!env.ERP) {
      return new Response("ERP Durable Object binding missing", {
        status: 500,
        headers: securityHeaders(),
      });
    }

    const stub = env.ERP.getByName("main");
    const response = await stub.fetch(request);

    const headers = new Headers(response.headers);
    for (const [k, v] of Object.entries(securityHeaders())) {
      headers.set(k, v);
    }

    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers,
    });
  },
};
