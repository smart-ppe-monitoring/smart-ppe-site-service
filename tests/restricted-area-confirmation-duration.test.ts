import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  updateCameraSafetyConfigSchema,
  updateSiteSafetyConfigSchema,
} from "../src/modules/safety-rule/safety-rule.validation";
import { updateSiteSafetyConfigSchema as updateSiteRouteSafetyConfigSchema } from "../src/modules/site/site.validation";
import { SafetyRuleService } from "../src/modules/safety-rule/safety-rule.service";
import { SafetyRuleRepository } from "../src/modules/safety-rule/safety-rule.repository";
import { SafetyRuleCacheService } from "../src/modules/safety-rule/safety-rule-cache.service";
import {
  CONFIG_RESOLUTION_SOURCE,
  DEFAULT_SAFETY_CONFIG,
  SAFETY_RULE_LIMITS,
} from "../src/modules/safety-rule/safety-rule.constant";
import { DEFAULT_SAFETY_CONFIG as SITE_DEFAULT_SAFETY_CONFIG } from "../src/common/constants/site.constant";
import { SiteRepository } from "../src/modules/site/site.repository";

const SITE_ID = "site-1";
const CAMERA_ID = "cam-1";

const baseSiteConfig = (overrides: Record<string, unknown> = {}) => ({
  id: "site-cfg-1",
  siteId: SITE_ID,
  confidenceThreshold: 0.8,
  helmetConfirmationDuration: 2.5,
  vestConfirmationDuration: 4.0,
  restrictedAreaConfirmationDuration: 3.0,
  cooldownDuration: 30,
  enableNoHelmet: true,
  enableNoVest: true,
  enableRestrictedArea: true,
  modelVersionId: null,
  updatedBy: null,
  createdAt: new Date(),
  updatedAt: new Date(),
  ...overrides,
});

const baseCameraOverride = (overrides: Record<string, unknown> = {}) => ({
  id: "cam-cfg-1",
  cameraId: CAMERA_ID,
  confidenceThreshold: null,
  helmetConfirmationDuration: null,
  vestConfirmationDuration: null,
  restrictedAreaConfirmationDuration: null,
  cooldownDuration: null,
  enableNoHelmet: null,
  enableNoVest: null,
  enableRestrictedArea: null,
  modelVersionId: null,
  createdAt: new Date(),
  updatedAt: new Date(),
  ...overrides,
});

const makeService = (opts: {
  siteConfig?: any;
  cameraSafety?: any;
  remoteConfig?: any;
  repoExtras?: Record<string, unknown>;
}) =>
  new SafetyRuleService(
    {
      findSiteById: async (id: string) => ({
        id,
        name: "Site X",
        code: "SX",
        status: "ACTIVE",
      }),
      findSiteSafetyConfig: async () => opts.siteConfig ?? null,
      findCameraSafetyConfig: async () => opts.cameraSafety ?? null,
      findRestrictedAreas: async () => [],
      recordAuditLog: async () => {},
      ...(opts.repoExtras ?? {}),
    } as any,
    {
      findCameraById: async (id: string) => ({
        id,
        siteId: SITE_ID,
        name: "CAM-01",
        code: "CAM-01",
        zoneId: null,
      }),
      findCameraConfig: async () => opts.remoteConfig ?? null,
    } as any,
    { findActiveModelVersion: async () => null } as any,
    new SafetyRuleCacheService(),
  );

describe("Independent restrictedAreaConfirmationDuration (Vùng cấm)", () => {
  it("default constants are 2s for restricted area in both constant modules", () => {
    assert.equal(DEFAULT_SAFETY_CONFIG.restrictedAreaConfirmationDuration, 2);
    assert.equal(
      SITE_DEFAULT_SAFETY_CONFIG.RESTRICTED_AREA_CONFIRMATION_DURATION,
      2,
    );
    assert.equal(
      SITE_DEFAULT_SAFETY_CONFIG.restrictedAreaConfirmationDuration,
      2,
    );
  });

  it("validates restrictedAreaConfirmationDuration range (1–60s) on site & camera schemas", () => {
    const min = SAFETY_RULE_LIMITS.MIN_CONFIRMATION_DURATION;
    const max = SAFETY_RULE_LIMITS.MAX_CONFIRMATION_DURATION;

    for (const schema of [
      updateSiteSafetyConfigSchema,
      updateSiteRouteSafetyConfigSchema,
      updateCameraSafetyConfigSchema,
    ]) {
      assert.equal(
        schema.safeParse({ restrictedAreaConfirmationDuration: min }).success,
        true,
      );
      assert.equal(
        schema.safeParse({ restrictedAreaConfirmationDuration: max }).success,
        true,
      );
      assert.equal(
        schema.safeParse({ restrictedAreaConfirmationDuration: 2.5 }).success,
        true,
      );

      const tooLow = schema.safeParse({
        restrictedAreaConfirmationDuration: min - 0.5,
      });
      assert.equal(tooLow.success, false);
      if (!tooLow.success) {
        assert.match(
          tooLow.error.issues[0].message,
          /Thời gian xác nhận vùng cấm tối thiểu/,
        );
      }

      const tooHigh = schema.safeParse({
        restrictedAreaConfirmationDuration: max + 1,
      });
      assert.equal(tooHigh.success, false);
      if (!tooHigh.success) {
        assert.match(
          tooHigh.error.issues[0].message,
          /Thời gian xác nhận vùng cấm tối đa/,
        );
      }

      assert.equal(
        schema.safeParse({ restrictedAreaConfirmationDuration: "3" }).success,
        false,
      );
    }

    // Site level không cho null (luôn có giá trị), camera override cho null (= kế thừa site)
    assert.equal(
      updateSiteSafetyConfigSchema.safeParse({
        restrictedAreaConfirmationDuration: null,
      }).success,
      false,
    );
    assert.equal(
      updateCameraSafetyConfigSchema.safeParse({
        restrictedAreaConfirmationDuration: null,
      }).success,
      true,
    );
  });

  it("getSystemDefault returns restrictedAreaConfirmationDuration = 2", () => {
    const service = makeService({});
    assert.equal(service.getSystemDefault().restrictedAreaConfirmationDuration, 2);
  });

  it("getEffectiveConfig resolves camera ?? site ?? default independently of helmet", async () => {
    // 1. System default
    const sys = await makeService({}).getEffectiveConfig({ siteId: SITE_ID });
    assert.equal(sys.source, CONFIG_RESOLUTION_SOURCE.SYSTEM_DEFAULT);
    assert.equal(sys.restrictedAreaConfirmationDuration, 2);

    // 2. Site level (độc lập với helmet 2.5)
    const site = await makeService({
      siteConfig: baseSiteConfig({ restrictedAreaConfirmationDuration: 7.5 }),
    }).getEffectiveConfig({ siteId: SITE_ID, cameraId: CAMERA_ID });
    assert.equal(site.source, CONFIG_RESOLUTION_SOURCE.SITE_LEVEL);
    assert.equal(site.helmetConfirmationDuration, 2.5);
    assert.equal(site.restrictedAreaConfirmationDuration, 7.5);

    // 3. Camera override chỉ vùng cấm -> được tính là override, helmet vẫn kế thừa site
    const camOnly = await makeService({
      siteConfig: baseSiteConfig(),
      cameraSafety: baseCameraOverride({
        restrictedAreaConfirmationDuration: 9,
      }),
    }).getEffectiveConfig({ siteId: SITE_ID, cameraId: CAMERA_ID });
    assert.equal(camOnly.source, CONFIG_RESOLUTION_SOURCE.CAMERA_OVERRIDE);
    assert.equal(camOnly.restrictedAreaConfirmationDuration, 9);
    assert.equal(camOnly.helmetConfirmationDuration, 2.5);
    assert.equal(camOnly.vestConfirmationDuration, 4.0);

    // 4. Camera override null cho vùng cấm (dù có helmet override) -> kế thừa site
    const camNull = await makeService({
      siteConfig: baseSiteConfig({ restrictedAreaConfirmationDuration: 3.0 }),
      cameraSafety: baseCameraOverride({ helmetConfirmationDuration: 5 }),
    }).getEffectiveConfig({ siteId: SITE_ID, cameraId: CAMERA_ID });
    assert.equal(camNull.source, CONFIG_RESOLUTION_SOURCE.CAMERA_OVERRIDE);
    assert.equal(camNull.helmetConfirmationDuration, 5);
    assert.equal(camNull.restrictedAreaConfirmationDuration, 3.0);

    // 5. Camera override toàn null -> không phải override, kế thừa site
    const allNull = await makeService({
      siteConfig: baseSiteConfig({ restrictedAreaConfirmationDuration: 4.5 }),
      cameraSafety: baseCameraOverride(),
    }).getEffectiveConfig({ siteId: SITE_ID, cameraId: CAMERA_ID });
    assert.equal(allNull.source, CONFIG_RESOLUTION_SOURCE.SITE_LEVEL);
    assert.equal(allNull.restrictedAreaConfirmationDuration, 4.5);
  });

  it("legacy records missing the field fall back to the helmet duration of the same record", async () => {
    // Site config cũ chưa có trường -> theo helmet của site
    const legacySite = baseSiteConfig({ helmetConfirmationDuration: 6 });
    delete (legacySite as any).restrictedAreaConfirmationDuration;
    const siteOnly = await makeService({ siteConfig: legacySite }).getEffectiveConfig({
      siteId: SITE_ID,
    });
    assert.equal(siteOnly.restrictedAreaConfirmationDuration, 6);

    // Legacy remote camera-service config (không có override cục bộ) thiếu trường -> helmet của remote
    const remoteEffective = await makeService({
      siteConfig: baseSiteConfig({ restrictedAreaConfirmationDuration: 3 }),
      remoteConfig: {
        id: "remote-cfg",
        cameraId: CAMERA_ID,
        helmetConfirmationDuration: 8,
      },
    }).getEffectiveConfig({ siteId: SITE_ID, cameraId: CAMERA_ID });
    assert.equal(remoteEffective.source, CONFIG_RESOLUTION_SOURCE.CAMERA_OVERRIDE);
    assert.equal(remoteEffective.helmetConfirmationDuration, 8);
    assert.equal(remoteEffective.restrictedAreaConfirmationDuration, 8);

    // Legacy remote chỉ có alias confirmationDuration -> cũng dùng làm fallback
    const remoteAlias = await makeService({
      remoteConfig: {
        id: "remote-cfg",
        cameraId: CAMERA_ID,
        confirmationDuration: 4,
      },
    }).getCameraSafetyConfig(CAMERA_ID);
    assert.equal(remoteAlias.helmetConfirmationDuration, 4);
    assert.equal(remoteAlias.restrictedAreaConfirmationDuration, 4);

    // getCameraSafetyConfig với legacy remote có helmet -> fallback helmet của remote
    const remoteCam = await makeService({
      remoteConfig: {
        id: "remote-cfg",
        cameraId: CAMERA_ID,
        helmetConfirmationDuration: 8,
        vestConfirmationDuration: 5,
      },
    }).getCameraSafetyConfig(CAMERA_ID);
    assert.equal(remoteCam.restrictedAreaConfirmationDuration, 8);

    // Remote có trường mới -> dùng đúng giá trị, không fallback
    const remoteNew = await makeService({
      remoteConfig: {
        id: "remote-cfg",
        cameraId: CAMERA_ID,
        helmetConfirmationDuration: 8,
        restrictedAreaConfirmationDuration: 11,
      },
    }).getCameraSafetyConfig(CAMERA_ID);
    assert.equal(remoteNew.restrictedAreaConfirmationDuration, 11);

    // Remote chỉ có trường mới cũng được nhận diện là cấu hình legacy hợp lệ
    const remoteOnlyNew = await makeService({
      remoteConfig: {
        id: "remote-cfg",
        cameraId: CAMERA_ID,
        restrictedAreaConfirmationDuration: 12,
      },
    }).getCameraSafetyConfig(CAMERA_ID);
    assert.equal(remoteOnlyNew.id, "remote-cfg");
    assert.equal(remoteOnlyNew.restrictedAreaConfirmationDuration, 12);
  });

  it("site config get/update return restrictedAreaConfirmationDuration and persist it", async () => {
    let upsertData: any = null;
    const service = makeService({
      siteConfig: baseSiteConfig({ restrictedAreaConfirmationDuration: 3.5 }),
      repoExtras: {
        upsertSiteSafetyConfig: async (_siteId: string, data: any) => {
          upsertData = data;
          return baseSiteConfig({
            restrictedAreaConfirmationDuration:
              data.restrictedAreaConfirmationDuration,
          });
        },
      },
    });

    const current = await service.getSiteSafetyConfig(SITE_ID);
    assert.equal(current.restrictedAreaConfirmationDuration, 3.5);

    const updated = await service.updateSiteSafetyConfig(SITE_ID, {
      restrictedAreaConfirmationDuration: 10,
    });
    assert.equal(upsertData.restrictedAreaConfirmationDuration, 10);
    assert.equal(updated.restrictedAreaConfirmationDuration, 10);
    assert.equal(updated.helmetConfirmationDuration, 2.5);
  });

  it("auto-provisioned site config defaults restrictedAreaConfirmationDuration to 2", async () => {
    let upsertData: any = null;
    const service = makeService({
      siteConfig: null,
      repoExtras: {
        upsertSiteSafetyConfig: async (_siteId: string, data: any) => {
          upsertData = data;
          return baseSiteConfig({
            helmetConfirmationDuration: data.helmetConfirmationDuration,
            restrictedAreaConfirmationDuration:
              data.restrictedAreaConfirmationDuration,
          });
        },
      },
    });
    const provisioned = await service.getSiteSafetyConfig(SITE_ID);
    assert.equal(upsertData.restrictedAreaConfirmationDuration, 2);
    assert.equal(provisioned.restrictedAreaConfirmationDuration, 2);
  });

  it("camera override get/update keep null (inherit) and numeric values", async () => {
    let camUpsertData: any = null;
    const service = makeService({
      cameraSafety: baseCameraOverride({ helmetConfirmationDuration: 5 }),
      repoExtras: {
        upsertCameraSafetyConfig: async (_cameraId: string, data: any) => {
          camUpsertData = data;
          return baseCameraOverride({
            restrictedAreaConfirmationDuration:
              data.restrictedAreaConfirmationDuration ?? null,
          });
        },
      },
    });

    const cam = await service.getCameraSafetyConfig(CAMERA_ID);
    assert.equal(cam.helmetConfirmationDuration, 5);
    assert.equal(cam.restrictedAreaConfirmationDuration, null);

    const updated = await service.updateCameraSafetyConfig(CAMERA_ID, {
      restrictedAreaConfirmationDuration: 6,
    });
    assert.equal(camUpsertData.restrictedAreaConfirmationDuration, 6);
    assert.equal(updated.restrictedAreaConfirmationDuration, 6);

    const cleared = await service.updateCameraSafetyConfig(CAMERA_ID, {
      restrictedAreaConfirmationDuration: null,
    });
    assert.equal(camUpsertData.restrictedAreaConfirmationDuration, null);
    assert.equal(cleared.restrictedAreaConfirmationDuration, null);
  });

  it("reset camera override (restore site) clears restricted area override so effective inherits site", async () => {
    let cameraSafety: any = baseCameraOverride({
      restrictedAreaConfirmationDuration: 9,
    });
    let deletedCameraId: string | null = null;
    const service = makeService({
      siteConfig: baseSiteConfig({ restrictedAreaConfirmationDuration: 3 }),
      repoExtras: {
        findCameraSafetyConfig: async () => cameraSafety,
        deleteCameraSafetyConfig: async (cameraId: string) => {
          deletedCameraId = cameraId;
          cameraSafety = null;
          return { count: 1 };
        },
      },
    });

    const before = await service.getEffectiveConfig({ cameraId: CAMERA_ID });
    assert.equal(before.restrictedAreaConfirmationDuration, 9);

    await service.deleteCameraSafetyConfig(CAMERA_ID);
    assert.equal(deletedCameraId, CAMERA_ID);

    const after = await service.getEffectiveConfig({ cameraId: CAMERA_ID });
    assert.equal(after.source, CONFIG_RESOLUTION_SOURCE.SITE_LEVEL);
    assert.equal(after.restrictedAreaConfirmationDuration, 3);

    const camView = await service.getCameraSafetyConfig(CAMERA_ID);
    assert.equal(camView.restrictedAreaConfirmationDuration, null);
  });

  it("SafetyRuleRepository maps restrictedAreaConfirmationDuration on site & camera upsert", async () => {
    const repo = new SafetyRuleRepository(null as any);
    const calls: Record<string, any[]> = { site: [], camera: [] };
    (repo as any).siteDb = {
      siteSafetyConfig: {
        upsert: async (args: any) => {
          calls.site.push(args);
          return args.create;
        },
      },
      cameraSafetyConfig: {
        upsert: async (args: any) => {
          calls.camera.push(args);
          return args.create;
        },
      },
    };

    // Site: có giá trị
    await repo.upsertSiteSafetyConfig(SITE_ID, {
      restrictedAreaConfirmationDuration: 5,
    });
    assert.equal(calls.site[0].update.restrictedAreaConfirmationDuration, 5);
    assert.equal(calls.site[0].create.restrictedAreaConfirmationDuration, 5);

    // Site: payload cũ chỉ có helmet -> update không ghi đè, create kế thừa helmet
    await repo.upsertSiteSafetyConfig(SITE_ID, { helmetConfirmationDuration: 7 });
    assert.equal(
      "restrictedAreaConfirmationDuration" in calls.site[1].update,
      false,
    );
    assert.equal(calls.site[1].create.restrictedAreaConfirmationDuration, 7);

    // Site: payload rỗng -> create mặc định 2
    await repo.upsertSiteSafetyConfig(SITE_ID, { cooldownDuration: 30 });
    assert.equal(calls.site[2].create.restrictedAreaConfirmationDuration, 2);

    // Camera: có giá trị, null (xóa override), và không gửi
    await repo.upsertCameraSafetyConfig(CAMERA_ID, {
      restrictedAreaConfirmationDuration: 4,
    });
    assert.equal(calls.camera[0].update.restrictedAreaConfirmationDuration, 4);
    assert.equal(calls.camera[0].create.restrictedAreaConfirmationDuration, 4);

    await repo.upsertCameraSafetyConfig(CAMERA_ID, {
      restrictedAreaConfirmationDuration: null,
    });
    assert.equal(calls.camera[1].update.restrictedAreaConfirmationDuration, null);
    assert.equal(calls.camera[1].create.restrictedAreaConfirmationDuration, null);

    await repo.upsertCameraSafetyConfig(CAMERA_ID, { cooldownDuration: 10 });
    assert.equal(
      "restrictedAreaConfirmationDuration" in calls.camera[2].update,
      false,
    );
    assert.equal(calls.camera[2].create.restrictedAreaConfirmationDuration, null);
  });

  it("SiteRepository formats restrictedAreaConfirmationDuration with helmet fallback for legacy rows", async () => {
    let row: any = {
      id: "cfg",
      siteId: SITE_ID,
      confidenceThreshold: "0.8000",
      helmetConfirmationDuration: 6,
      vestConfirmationDuration: 4,
    };
    let upsertArgs: any = null;
    const repo = new SiteRepository({
      siteSafetyConfig: {
        findUnique: async () => row,
        upsert: async (args: any) => {
          upsertArgs = args;
          return { ...args.create };
        },
      },
    } as any);

    const legacy = await repo.findSafetyConfigBySiteId(SITE_ID);
    assert.equal(legacy.restrictedAreaConfirmationDuration, 6);

    row = { ...row, restrictedAreaConfirmationDuration: 2.5 };
    const modern = await repo.findSafetyConfigBySiteId(SITE_ID);
    assert.equal(modern.restrictedAreaConfirmationDuration, 2.5);

    const created = await repo.upsertSafetyConfig(SITE_ID, {
      restrictedAreaConfirmationDuration: 12,
    });
    assert.equal(upsertArgs.update.restrictedAreaConfirmationDuration, 12);
    assert.equal(upsertArgs.create.restrictedAreaConfirmationDuration, 12);
    assert.equal(created.restrictedAreaConfirmationDuration, 12);

    await repo.upsertSafetyConfig(SITE_ID, { helmetConfirmationDuration: 9 });
    assert.equal(upsertArgs.create.restrictedAreaConfirmationDuration, 9);

    await repo.upsertSafetyConfig(SITE_ID, {});
    assert.equal(upsertArgs.create.restrictedAreaConfirmationDuration, 2);
  });
});
