import { describe, it } from "node:test";
import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import siteApp from "../src/site.app";
import { SiteService } from "../src/modules/site/site.service";
import { SiteRepository } from "../src/modules/site/site.repository";
import { SafetyRuleCacheService } from "../src/modules/safety-rule/safety-rule-cache.service";
import { updateSiteSafetyConfigSchema as siteUpdateSchema } from "../src/modules/site/site.validation";
import { updateSiteSafetyConfigSchema as canonicalUpdateSchema } from "../src/modules/safety-rule/safety-rule.validation";
import { envConfig } from "../src/config/env.config";
import { GATEWAY_HEADERS } from "../src/common/constants/gateway.constant";

describe("SITE-P1-01: Gateway internal bypass, cache invalidation, SafetyConfig parity & raw search", () => {
  it("allows M2M /api/v1/safety-rules/internal/system-default without Gateway secret while blocking external /api/v1/safety-rules/system-default", async () => {
    const origGateway = envConfig.gateway.internalSecret;
    const origInternal = envConfig.internalService.token;
    const server = siteApp.listen(0);
    const { port } = server.address() as AddressInfo;
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      (envConfig.gateway as any).internalSecret = "s".repeat(32);
      (envConfig.internalService as any).token = "m".repeat(32);

      const internalRes = await fetch(
        `${baseUrl}/api/v1/safety-rules/internal/system-default`,
        {
          headers: {
            [GATEWAY_HEADERS.INTERNAL_SERVICE_TOKEN]: "m".repeat(32),
          },
        },
      );
      assert.equal(internalRes.status, 200);

      const externalRes = await fetch(
        `${baseUrl}/api/v1/safety-rules/system-default`,
      );
      assert.equal(externalRes.status, 403);
    } finally {
      (envConfig.gateway as any).internalSecret = origGateway;
      (envConfig.internalService as any).token = origInternal;
      await new Promise((resolve) => server.close(() => resolve(undefined)));
    }
  });

  it("invalidates SafetyRuleCache across all Site, Zone & RestrictedArea mutations without evicting sibling sites", async () => {
    const cache = new SafetyRuleCacheService(60_000);
    const site1 = "01950000-0000-7000-8000-000000000001";
    const site10 = "01950000-0000-7000-8000-000000000010";
    cache.set(`effective:site:${site1}`, { siteId: site1 } as any);
    cache.set(`effective:site:${site1}:camera:cam-1`, { siteId: site1 } as any);
    cache.set(`effective:site:${site10}`, { siteId: site10 } as any);

    cache.invalidateSite(site1, true);
    assert.equal(cache.get(`effective:site:${site1}`), null);
    assert.equal(cache.getForCamera("cam-1"), null);
    assert.ok(cache.get(`effective:site:${site10}`));

    const invalidated: string[] = [];
    const trackingCache: any = {
      invalidateSite: (id: string) => {
        invalidated.push(id);
      },
    };
    const mockRepo: any = {
      findSiteById: async (id: string) => ({
        id,
        code: "SITE_01",
        name: "Site 1",
        status: "ACTIVE",
        _count: { zones: 0, restrictedAreas: 0 },
      }),
      updateSite: async (id: string) => ({ id }),
      archiveSite: async (id: string) => ({ id }),
      deleteSite: async (id: string) => ({ id }),
      findZoneByCode: async () => null,
      findZoneById: async (id: string) => ({
        id,
        siteId: site1,
        code: "Z1",
        name: "Zone 1",
        restrictedAreas: [],
      }),
      createZone: async (d: any) => ({ id: "z-1", ...d }),
      updateZone: async (id: string) => ({ id, siteId: site1 }),
      deleteZone: async (id: string) => ({ id }),
      createRestrictedArea: async (d: any) => ({ id: "ra-1", ...d }),
      findRestrictedAreaById: async (id: string) => ({ id, siteId: site1 }),
      updateRestrictedArea: async (id: string) => ({ id, siteId: site1 }),
      deleteRestrictedArea: async (id: string) => ({ id }),
    };
    const mockCamClient: any = {
      notifySiteDeleted: async () => ({ notified: true, affectedCount: 0 }),
      notifyZoneDeleted: async () => ({ notified: true, affectedCount: 0 }),
    };
    const service = new SiteService(
      mockRepo,
      { recordLog: async () => {} },
      trackingCache,
      mockCamClient,
    );

    await service.updateSite(site1, { name: "Updated" });
    await service.archiveSite(site1);
    await service.deleteSite(site1, true);
    await service.createZone({ siteId: site1, name: "Z", code: "Z1" });
    await service.updateZone("z-1", { name: "Z2" });
    await service.deleteZone("z-1");
    await service.createRestrictedArea({
      siteId: site1,
      name: "RA",
      boundary: [],
    });
    await service.updateRestrictedArea("ra-1", { name: "RA2" });
    await service.deleteRestrictedArea("ra-1");

    assert.equal(invalidated.length, 9);
    assert.ok(invalidated.every((id) => id === site1));
  });

  it("shares canonical SafetyConfig validation and persists modelVersionId on upsert create without double-escaping _", async () => {
    assert.equal(siteUpdateSchema, canonicalUpdateSchema);
    assert.equal(
      siteUpdateSchema.safeParse({ confidenceThreshold: 1.0 }).success,
      false,
    );
    assert.equal(
      siteUpdateSchema.safeParse({ helmetConfirmationDuration: 0.5 }).success,
      false,
    );

    let capturedUpsertArgs: any = null;
    let capturedSiteWhere: any = null;
    const mockPrisma: any = {
      siteSafetyConfig: {
        upsert: async (args: any) => {
          capturedUpsertArgs = args;
          return {
            id: "cfg-1",
            siteId: args.create.siteId,
            confidenceThreshold: args.create.confidenceThreshold,
            helmetConfirmationDuration: args.create.helmetConfirmationDuration,
            vestConfirmationDuration: args.create.vestConfirmationDuration,
            cooldownDuration: args.create.cooldownDuration,
            enableNoHelmet: args.create.enableNoHelmet,
            enableNoVest: args.create.enableNoVest,
            enableRestrictedArea: args.create.enableRestrictedArea,
            modelVersionId: args.create.modelVersionId,
            createdAt: new Date(),
            updatedAt: new Date(),
          };
        },
      },
      site: {
        count: async () => 1,
        findMany: async (args: any) => {
          capturedSiteWhere = args.where;
          return [];
        },
      },
    };

    const repo = new SiteRepository(mockPrisma);
    await repo.upsertSafetyConfig("site-mv-1", {
      modelVersionId: "yolov8m-ppe-v2",
    });
    assert.equal(capturedUpsertArgs.create.modelVersionId, "yolov8m-ppe-v2");

    await repo.findAllSites({ search: "SITE_01" });
    assert.equal(capturedSiteWhere.OR[0].name.contains, "SITE_01");
    assert.equal(capturedSiteWhere.OR[1].code.contains, "SITE_01");
  });
});
