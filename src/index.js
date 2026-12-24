import { DurableObject } from "cloudflare:workers";
import { securityHeaders, rateLimit } from "./security-shield.js";

const PORT = 8080;
const KEYS = [
  "CF_ACCOUNT_ID", "D1_DATABASE_ID", "CF_API_TOKEN", "SECRET_KEY",
  "SMTP_HOST", "SMTP_USER", "SMTP_PASS",
  "AADHAAR_API_URL", "AADHAAR_API_KEY",
  "WA_TOKEN", "WA_PHONE_ID", "WA_API_VERSION",
];

export class ErpContainer extends DurableObject {
  async fetch(request) {
    this.starting ??= this.boot().finally(() => { this.starting = undefined; });
    await this.starting;

    const url = new URL(request.url);
    url.protocol = "http:";
    return this.ctx.container.getTcpPort(PORT).fetch(new Request(url, request), { redirect: "manual" });
  }

  async boot() {
    const container = this.ctx.container;
    if (!container.running) {
      const env = {};
      for (const k of KEYS) if (this.env[k]) env[k] = this.env[k];
      container.start({ env, enableInternet: true });
    }
    await container.setInactivityTimeout(30 * 60 * 1000);

    const port = container.getTcpPort(PORT);
    for (let i = 0; i < 100; i++) {
      try {
        const r = await port.fetch("http://container/static/ready", { signal: AbortSignal.timeout(1000) });
        await r.body?.cancel();
        return; // any HTTP answer means the server is up
      } catch {
        await scheduler.wait(200);
      }
    }
    throw new Error("Flask container did not start");
  }
}

export default {
  async fetch(request, env) {
    const ip = request.headers.get("cf-connecting-ip") || "unknown";
    const path = new URL(request.url).pathname;
    // Stricter for login, OTP and registration submissions
    const sensitive = request.method === "POST" && ["/", "/otp", "/register"].includes(path);
    const limit = sensitive ? rateLimit("auth:" + ip, 30) : rateLimit("all:" + ip, 600);
    if (!limit.allowed) {
      return new Response("Too many requests. Wait a minute and try again.",
        { status: 429, headers: securityHeaders({ "retry-after": "60" }) });
    }

    // One instance only: OTPs are kept in the app's memory
    const response = await env.ERP.getByName("main").fetch(request);
    const secured = new Response(response.body, response);
    for (const [k, v] of Object.entries(securityHeaders())) secured.headers.set(k, v);
    return secured;
  },
};
