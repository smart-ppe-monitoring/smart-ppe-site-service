import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { envConfig, envSchema } from "../src/config/env.config";
import { CameraServiceClient } from "../src/clients/camera.client";
import { SiteService } from "../src/modules/site/site.service";

describe("GRP-P0-01 & GRP-P0-04: Site production env & Camera deletion sync", () => {
  it("validates satellite production env without Identity/OAuth/Encryption secrets", () => {
    const parsed = envSchema.safeParse({
      NODE_ENV: "production",
      SITE_DATABASE_URL:
        "postgresql://ppe_site_user:pass@ppe-postgres:5432/ppe_site_db",
      CORS_ALLOWED_ORIGINS: "https://fe-ppe.vercel.app",
      AUTH_JWKS_URL: "http://identity-service:9999/.well-known/jwks.json",
      GATEWAY_INTERNAL_SECRET: "g".repeat(32),
      INTERNAL_SERVICE_TOKEN: "i".repeat(32),
    });

    assert.equal(parsed.success, true);
    if (parsed.success) {
      assert.equal(parsed.data.REDIS_PORT, 6379);
    }
  });

  it("SiteService.deleteSite (force=true) and deleteZone notify CameraServiceClient", async () => {
    const siteId = "018f28a3-9b81-7000-8000-111111111111";
    const zoneId = "018f28a3-9b81-7000-8000-222222222222";
    const siteCalls: any[] = [];
    const zoneCalls: any[] = [];

    const mockRepo: any = {
      findSiteById: async () => ({
        id: siteId,
        code: "SITE-01",
        name: "Site 01",
        status: "ACTIVE",
        _count: { zones: 0, restrictedAreas: 0 },
      }),
      deleteSite: async (id: string) => ({ id }),
      findZoneById: async () => ({
        id: zoneId,
        siteId,
        code: "Z1",
        name: "Zone 1",
        restrictedAreas: [],
      }),
      deleteZone: async (id: string) => ({ id }),
    };

    const mockAudit: any = { recordLog: async () => {} };
    const mockCache: any = {};
    const mockCameraClient = {
      notifySiteDeleted: async (payload: any) => {
        siteCalls.push(payload);
        return { notified: true, affectedCount: 2 };
      },
      notifyZoneDeleted: async (payload: any) => {
        zoneCalls.push(payload);
        return { notified: true, affectedCount: 1 };
      },
    };

    const service = new SiteService(
      mockRepo,
      mockAudit,
      mockCache,
      mockCameraClient,
    );

    await service.deleteSite(siteId, true, "admin-1");
    assert.equal(siteCalls.length, 1);
    assert.equal(siteCalls[0].siteId, siteId);
    assert.equal(siteCalls[0].reason, "SITE_FORCE_DELETED");

    await service.deleteZone(zoneId, false);
    assert.equal(zoneCalls.length, 1);
    assert.equal(zoneCalls[0].zoneId, zoneId);
    assert.equal(zoneCalls[0].siteId, siteId);
  });

  it("CameraServiceClient.notifySiteDeleted retries on transient 503 and returns affectedCount", async () => {
    const originalFetch = globalThis.fetch;
    const origToken = envConfig.internalService.token;
    let attempts = 0;

    try {
      (envConfig.internalService as any).token = "test_internal_service_token_32chars";
      globalThis.fetch = (async (_url: any, init: any) => {
        attempts += 1;
        assert.equal(init.method, "POST");
        assert.equal(
          init.headers["x-internal-service-token"],
          "test_internal_service_token_32chars",
        );
        if (attempts === 1) {
          return new Response(JSON.stringify({ success: false }), { status: 503 });
        }
        return new Response(
          JSON.stringify({ success: true, data: { affectedCount: 3 } }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }) as any;

      const client = new CameraServiceClient("http://camera-service:8892", 2000, {
        retryDelaysMs: [0, 0],
      });
      const res = await client.notifySiteDeleted({
        siteId: "018f28a3-9b81-7000-8000-111111111111",
      });

      assert.equal(attempts, 2);
      assert.equal(res.notified, true);
      assert.equal(res.affectedCount, 3);
    } finally {
      globalThis.fetch = originalFetch;
      (envConfig.internalService as any).token = origToken;
    }
  });
});
