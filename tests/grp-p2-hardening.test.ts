import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { SiteRepository } from "../src/modules/site/site.repository";
import { SiteService } from "../src/modules/site/site.service";
import { siteDetailQuerySchema } from "../src/modules/site/site.validation";

describe("GRP-P2-01 Site Service Bounded Site Detail Queries", () => {
  it("SiteRepository.findSiteById omits unbounded zones/safetyConfigs joins by default and bounds zones when requested", async () => {
    const capturedIncludes: any[] = [];
    const repo = new SiteRepository({
      site: {
        findUnique: async ({ include }: any) => {
          capturedIncludes.push(include);
          return {
            id: "018f0000-0000-7000-8000-000000000001",
            name: "Site A",
            code: "SITE-A",
            _count: { zones: 25, restrictedAreas: 4 },
          };
        },
      },
    } as any);

    await repo.findSiteById("018f0000-0000-7000-8000-000000000001");
    assert.equal(capturedIncludes[0].zones, undefined);
    assert.equal(capturedIncludes[0].safetyConfigs, undefined);
    assert.ok(capturedIncludes[0]._count);

    await repo.findSiteById("018f0000-0000-7000-8000-000000000001", {
      includeZones: true,
      includeSafetyConfigs: true,
      zonesLimit: 50,
    });
    assert.deepStrictEqual(capturedIncludes[1].zones, {
      orderBy: { code: "asc" },
      take: 50,
    });
    assert.equal(capturedIncludes[1].safetyConfigs, true);
  });

  it("siteDetailQuerySchema defaults includeZones=false and includeSafetyConfigs=true", () => {
    const defaults = siteDetailQuerySchema.parse({});
    assert.equal(defaults.includeZones, false);
    assert.equal(defaults.includeSafetyConfigs, true);

    const custom = siteDetailQuerySchema.parse({
      includeZones: "true",
      includeSafetyConfigs: "false",
    });
    assert.equal(custom.includeZones, true);
    assert.equal(custom.includeSafetyConfigs, false);

    const svc = new SiteService({
      findSiteById: async (_id: string, opts?: any) => ({
        id: _id,
        opts,
      }),
    } as any);
    assert.ok(svc);
  });
});
