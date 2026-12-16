import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import jwt from "jsonwebtoken";
import { jwtConfig } from "../src/config/jwt.config";
import { envSchema } from "../src/config/env.config";
import { JWT_PURPOSE } from "../src/common/constants/jwt.constant";
import { ROLES } from "../src/common/constants/role.constant";
import { PERMISSIONS } from "../src/common/constants/permission.constant";
import { ERROR_CODE } from "../src/common/errors/error-code";
import { authMiddleware, extractTokenFromRequest } from "../src/middlewares/auth.middleware";
import { requirePermission } from "../src/middlewares/permission.middleware";
import { errorMiddleware } from "../src/middlewares/error.middleware";
import { SafetyRuleCacheService } from "../src/modules/safety-rule/safety-rule-cache.service";

describe("M10 Site Service Backbone Hardening", () => {
  it("extractTokenFromRequest prioritizes Bearer header over cookie and blocks ?access_token=", async () => {
    const token = extractTokenFromRequest({
      headers: { authorization: "Bearer bearer-1" },
      cookies: { accessToken: "cookie-1" },
    } as any);
    assert.equal(token, "bearer-1");

    let err: any;
    await authMiddleware(
      { query: { access_token: "leaked" }, headers: {} } as any,
      {} as any,
      (e?: any) => (err = e),
    );
    assert.equal(err?.statusCode, 400);
  });

  it("x-api-key JWT rejects regular user tokens without API-key claim", async () => {
    const { publicKey, privateKey } = generateKeyPairSync("rsa", {
      modulusLength: 2048,
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    const origPublic = jwtConfig.publicKey;
    (jwtConfig as any).publicKey = publicKey;
    try {
      const userJwt = jwt.sign(
        {
          id: "01950000-0000-7000-8000-000000000021",
          email: "mgr@ppe.local",
          role: ROLES.SAFETY_MANAGER,
          purpose: JWT_PURPOSE.ACCESS,
        },
        privateKey,
        { algorithm: "RS256" },
      );

      let err: any;
      await authMiddleware(
        { query: {}, headers: { "x-api-key": userJwt } } as any,
        {} as any,
        (e?: any) => (err = e),
      );
      assert.ok(err);
      assert.equal(err.statusCode, 401);
    } finally {
      (jwtConfig as any).publicKey = origPublic;
    }
  });

  it("requirePermission fails closed when non-Admin has explicit empty permissions: []", () => {
    const req: any = {
      user: {
        id: "01950000-0000-7000-8000-000000000022",
        role: ROLES.SAFETY_MANAGER,
        permissions: [],
      },
    };
    let err: any;
    requirePermission(PERMISSIONS.PPE_SITE_READ)(req, {} as any, (e?: any) => (err = e));
    assert.equal(err?.statusCode, 403);
    assert.equal(err?.code, ERROR_CODE.FORBIDDEN);
  });

  it("errorMiddleware returns HTTP 413 for payload too large errors", () => {
    let statusCode = 0;
    const res: any = {
      headersSent: false,
      status: (c: number) => {
        statusCode = c;
        return res;
      },
      json: () => {},
    };
    errorMiddleware(
      Object.assign(new Error("request entity too large"), { type: "entity.too.large", status: 413 }),
      { headers: {} } as any,
      res,
      () => {},
    );
    assert.equal(statusCode, 413);
  });

  it("SafetyRuleCacheService resubscribes on ready and ignores async subscribe rejection", () => {
    const cache = new SafetyRuleCacheService();
    const events: Record<string, Function> = {};
    let subCalls = 0;
    cache.initPubSub({
      subscribe: () => {
        subCalls++;
        return Promise.reject(new Error("offline"));
      },
      on: (ev: string, fn: Function) => {
        events[ev] = fn;
      },
    });
    assert.equal(subCalls, 1);
    events.ready?.();
    assert.equal(subCalls, 2);
  });

  it("envSchema rejects localhost SITE_DATABASE_URL in production", () => {
    const res = envSchema.safeParse({
      NODE_ENV: "production",
      JWT_ALGORITHM: "RS256",
      SITE_DATABASE_URL: "postgresql://u:p@localhost:5433/ppe_site_db",
      CORS_ALLOWED_ORIGINS: "https://fe-ppe.vercel.app",
      AUTH_JWKS_URL: "http://identity-service:9999/.well-known/jwks.json",
      GATEWAY_INTERNAL_SECRET: "g".repeat(32),
      INTERNAL_SERVICE_TOKEN: "i".repeat(32),
    });
    assert.equal(res.success, false);
  });
});

