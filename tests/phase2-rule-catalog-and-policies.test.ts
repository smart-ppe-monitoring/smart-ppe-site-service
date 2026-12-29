import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  DEFAULT_MODEL_CAPABILITIES,
  DEFAULT_SEED_RULE_CATALOG,
  RULE_CONFIG_SOURCE,
} from "../src/common/constants/rule-catalog.constant";
import {
  mergeAndSyncRuleConfigs,
  resolveEffectiveRuleConfigs,
} from "../src/modules/safety-rule/rule-config.helper";
import { RuleCatalogService } from "../src/modules/safety-rule/rule-catalog.service";
import {
  createRuleCatalogSchema,
  updateRuleCatalogSchema,
} from "../src/modules/safety-rule/rule-catalog.validation";
import { updateZoneSafetyConfigSchema } from "../src/modules/safety-rule/safety-rule.validation";
import { SafetyRuleService } from "../src/modules/safety-rule/safety-rule.service";
import { SafetyRuleCacheService } from "../src/modules/safety-rule/safety-rule-cache.service";
import { ROLES } from "../src/common/constants/role.constant";

const SITE_ID = "01950000-0000-7000-8000-000000000001";
const ZONE_ID = "01950000-0000-7000-8000-000000000011";
const CAM_ID = "01950000-0000-7000-8000-000000000021";

describe("Phase 2 — SafetyRuleCatalog & 3-Tier ruleConfigs[]", () => {
  it("DEFAULT_SEED_RULE_CATALOG has 3 enabled core rules + 4 disabled extended PPE rules", () => {
    const enabledCodes = DEFAULT_SEED_RULE_CATALOG.filter((r) => r.defaultParams.enabled).map(
      (r) => r.code,
    );
    const disabledCodes = DEFAULT_SEED_RULE_CATALOG.filter((r) => !r.defaultParams.enabled).map(
      (r) => r.code,
    );
    assert.deepEqual(enabledCodes.sort(), ["NO_HELMET", "NO_VEST", "RESTRICTED_AREA"]);
    assert.deepEqual(disabledCodes.sort(), ["NO_BOOTS", "NO_GLOVES", "NO_GOGGLES", "NO_HARNESS"]);
    assert.equal(DEFAULT_SEED_RULE_CATALOG.length, 7);
  });

  it("validates create/update catalog schemas and zone safety config schema", () => {
    const valid = createRuleCatalogSchema.safeParse({
      code: "no_mask",
      category: "PPE",
      displayNameVi: "Thiếu khẩu trang",
      displayNameEn: "No Mask",
      colorHex: "#10b981",
    });
    assert.equal(valid.success, true);
    if (valid.success) {
      assert.equal(valid.data.code, "NO_MASK");
    }

    const badCode = createRuleCatalogSchema.safeParse({
      code: "123-bad",
      category: "PPE",
      displayNameVi: "Sai",
      displayNameEn: "Bad",
    });
    assert.equal(badCode.success, false);

    assert.equal(updateRuleCatalogSchema.safeParse({}).success, false);
    assert.equal(
      updateZoneSafetyConfigSchema.safeParse({
        ruleConfigs: [
          {
            code: "NO_GLOVES",
            enabled: true,
            confirmationSeconds: 3.5,
            cooldownSeconds: 45,
            minConfidence: 0.45,
            schedules: [
              {
                daysOfWeek: [1, 2, 3, 4, 5],
                startTime: "07:00",
                endTime: "18:00",
                timezone: "Asia/Ho_Chi_Minh",
              },
            ],
          },
        ],
      }).success,
      true,
    );
  });

  it("dual-syncs ruleConfigs[] and legacy flat columns bidirectionally", () => {
    const fromArray = mergeAndSyncRuleConfigs(
      [],
      [
        {
          code: "NO_HELMET",
          enabled: false,
          confirmationSeconds: 3,
          cooldownSeconds: 40,
          minConfidence: 0.72,
        },
        {
          code: "NO_GLOVES",
          enabled: true,
          confirmationSeconds: 2.5,
          cooldownSeconds: 60,
          minConfidence: 0.45,
        },
      ],
      {},
      false,
    );
    assert.equal(fromArray.flat.enableNoHelmet, false);
    assert.equal(fromArray.flat.helmetConfirmationDuration, 3);
    assert.equal(fromArray.flat.cooldownDuration, 40);
    assert.equal(fromArray.flat.confidenceThreshold, 0.72);
    assert.equal(fromArray.ruleConfigs.length, 2);

    const fromLegacy = mergeAndSyncRuleConfigs(
      fromArray.ruleConfigs,
      undefined,
      { enableNoVest: false, vestConfirmationDuration: 6 },
      true,
    );
    assert.equal(
      fromLegacy.ruleConfigs.find((r) => r.code === "NO_VEST")?.enabled,
      false,
    );
    assert.equal(
      fromLegacy.ruleConfigs.find((r) => r.code === "NO_VEST")?.confirmationSeconds,
      6,
    );
    assert.equal(
      fromLegacy.ruleConfigs.find((r) => r.code === "NO_GLOVES")?.enabled,
      true,
    );
  });

  it("resolves 3-tier inheritance Catalog -> Site -> Zone -> Camera and modelSupported flags", () => {
    const resolved = resolveEffectiveRuleConfigs({
      catalog: DEFAULT_SEED_RULE_CATALOG.map((r) => ({ ...r })),
      siteRuleConfigs: [
        { code: "NO_HELMET", enabled: true, confirmationSeconds: 2.5, minConfidence: 0.75 },
        { code: "NO_GLOVES", enabled: false, confirmationSeconds: 4 },
      ],
      zoneRuleConfigs: [
        { code: "NO_HELMET", confirmationSeconds: 3.5 },
        { code: "NO_GLOVES", enabled: true, minConfidence: 0.45 },
      ],
      cameraRuleConfigs: [
        { code: "NO_HELMET", enabled: false },
      ],
      modelCapabilities: {
        modelFamily: "YOLO11",
        task: "OBJECT_DETECTION",
        supportedClasses: ["person", "helmet", "safety_vest", "safety_gloves"],
        supportedRuleCodes: ["NO_HELMET", "NO_VEST", "RESTRICTED_AREA", "NO_GLOVES"],
      },
    });

    const helmet = resolved.find((r) => r.code === "NO_HELMET")!;
    assert.equal(helmet.enabled, false);
    assert.equal(helmet.confirmationSeconds, 3.5);
    assert.equal(helmet.minConfidence, 0.75);
    assert.equal(helmet.effectiveSource, RULE_CONFIG_SOURCE.CAMERA_OVERRIDE);
    assert.equal(helmet.modelSupported, true);

    const gloves = resolved.find((r) => r.code === "NO_GLOVES")!;
    assert.equal(gloves.enabled, true);
    assert.equal(gloves.confirmationSeconds, 4);
    assert.equal(gloves.minConfidence, 0.45);
    assert.equal(gloves.effectiveSource, RULE_CONFIG_SOURCE.ZONE_OVERRIDE);
    assert.equal(gloves.modelSupported, true);

    const goggles = resolved.find((r) => r.code === "NO_GOGGLES")!;
    assert.equal(goggles.enabled, false);
    assert.equal(goggles.effectiveSource, RULE_CONFIG_SOURCE.CATALOG_DEFAULT);
    assert.equal(goggles.modelSupported, false);
  });

  it("RuleCatalogService publishes Redis update on create/archive and preserves archived rules on includeArchived", async () => {
    const store = new Map<string, any>();
    const published: Array<{ channel: string; message: string }> = [];

    const mockRepo: any = {
      async findAll(q: any) {
        return Array.from(store.values()).filter(
          (r) => (q?.includeArchived || !r.isArchived) && (!q?.category || r.category === q.category),
        );
      },
      async findByCode(code: string) {
        return Array.from(store.values()).find((r) => r.code === code) ?? null;
      },
      async findById(id: string) {
        return store.get(id) ?? null;
      },
      async create(data: any) {
        const row = {
          id: "01950000-0000-7000-8000-000000000099",
          ...data,
          isArchived: false,
          createdAt: new Date(),
          updatedAt: new Date(),
        };
        store.set(row.id, row);
        return row;
      },
      async setArchived(id: string, isArchived: boolean) {
        const row = { ...store.get(id), isArchived, updatedAt: new Date() };
        store.set(id, row);
        return row;
      },
    };

    const service = new RuleCatalogService(mockRepo, () => ({
      publish: async (channel: string, message: string) => {
        published.push({ channel, message });
      },
    }));

    const created = await service.createRule({
      code: "NO_EARPLUGS",
      category: "PPE",
      displayNameVi: "Thiếu nút tai",
      displayNameEn: "No Earplugs",
      icon: "Ear",
      colorHex: "#6366f1",
      defaultSeverity: "MEDIUM",
      alertTemplateVi: "Phát hiện {displayName} tại {cameraName}",
      aiStrategyType: "PPE_BODY_REGION",
      aiRuleMetadata: { targetClass: "earplugs", bodyRegion: "face" },
      defaultParams: { enabled: false, confirmationSeconds: 3, cooldownSeconds: 30, minConfidence: 0.5 },
      sortOrder: 80,
    });
    assert.equal(created.code, "NO_EARPLUGS");
    assert.equal(published.length, 1);

    await service.setArchived(created.id!, true);
    assert.equal(published.length, 2);

    const activeOnly = await service.listCatalog({ includeArchived: false });
    assert.equal(activeOnly.find((r) => r.code === "NO_EARPLUGS"), undefined);

    const withArchived = await service.listCatalog({ includeArchived: true });
    assert.equal(withArchived.find((r) => r.code === "NO_EARPLUGS")?.isArchived, true);
  });

  it("SafetyRuleService.getEffectiveConfig merges Zone policy and returns dual-format legacy + ruleConfigs[]", async () => {
    const cache = new SafetyRuleCacheService();
    const published: string[] = [];
    cache.setPublisherClient({
      publish: async (ch: string) => {
        published.push(ch);
      },
    });

    const repo: any = {
      async findSiteById() {
        return { id: SITE_ID, name: "Site A", code: "SA", status: "ACTIVE" };
      },
      async findZoneById() {
        return { id: ZONE_ID, siteId: SITE_ID, name: "Welding Zone", code: "Z-WELD", status: "ACTIVE" };
      },
      async findSiteSafetyConfig() {
        return {
          id: "sc-1",
          siteId: SITE_ID,
          confidenceThreshold: 0.8,
          helmetConfirmationDuration: 2,
          vestConfirmationDuration: 4,
          restrictedAreaConfirmationDuration: 2,
          cooldownDuration: 30,
          enableNoHelmet: true,
          enableNoVest: true,
          enableRestrictedArea: true,
          ruleConfigs: [{ code: "NO_HELMET", enabled: true, confirmationSeconds: 2 }],
          configVersion: 3,
          modelVersionId: null,
        };
      },
      async findZoneSafetyConfig() {
        return {
          id: "zc-1",
          zoneId: ZONE_ID,
          ruleConfigs: [
            { code: "NO_HELMET", confirmationSeconds: 5 },
            { code: "NO_GLOVES", enabled: true, minConfidence: 0.4 },
          ],
          configVersion: 2,
          modelVersionId: null,
          createdAt: new Date(),
          updatedAt: new Date(),
        };
      },
      async findCameraSafetyConfig() {
        return null;
      },
      async findRestrictedAreas() {
        return [];
      },
    };

    const cameraClient: any = {
      async findCameraWithConfig() {
        return {
          camera: { id: CAM_ID, siteId: SITE_ID, zoneId: ZONE_ID, name: "Cam 1", code: "CAM-01" },
          config: null,
        };
      },
    };

    const reportingClient: any = {
      async findActiveModelVersion() {
        return {
          id: "mv-1",
          modelId: "m-1",
          modelName: "YOLO11",
          modelCode: "YOLO11",
          version: "2.0.0",
          framework: "PyTorch",
          inputSize: "640x640",
          status: "DEPLOYED",
          metrics: {},
          capabilities: DEFAULT_MODEL_CAPABILITIES,
        };
      },
    };

    const catalogService: any = {
      async listAllCached() {
        return DEFAULT_SEED_RULE_CATALOG.map((r) => ({ ...r }));
      },
    };

    const service = new SafetyRuleService(
      repo,
      cameraClient,
      reportingClient,
      cache,
      catalogService,
    );

    const eff = await service.getEffectiveConfig(
      { cameraId: CAM_ID },
      undefined,
      { role: ROLES.ADMIN },
    );

    assert.equal(eff.zoneId, ZONE_ID);
    assert.equal(eff.source, "ZONE_OVERRIDE");
    assert.equal(eff.helmetConfirmationDuration, 5);
    assert.equal(eff.rules.enableNoHelmet, true);
    assert.equal(eff.configVersion, 5);
    assert.equal(Array.isArray(eff.ruleConfigs), true);
    assert.equal(eff.ruleConfigs!.find((r) => r.code === "NO_GLOVES")?.enabled, true);
    assert.equal(eff.ruleConfigs!.find((r) => r.code === "NO_GLOVES")?.modelSupported, false);
  });

  it("SafetyRuleService.deleteCameraSafetyConfig publishes ppe.rules.updated for AI hot-reload", async () => {
    const cache = new SafetyRuleCacheService();
    const published: Array<{ channel: string; payload: any }> = [];
    cache.setPublisherClient({
      publish: async (channel: string, message: string) => {
        published.push({ channel, payload: JSON.parse(message) });
      },
    });

    const repo: any = {
      async findSiteById() {
        return { id: SITE_ID, name: "Site A", code: "SA", status: "ACTIVE" };
      },
      async deleteCameraSafetyConfig() {
        return { count: 1 };
      },
      async recordAuditLog() {},
    };
    const cameraClient: any = {
      async findCameraById() {
        return { id: CAM_ID, siteId: SITE_ID, zoneId: ZONE_ID, name: "Cam 1", code: "CAM-01" };
      },
    };
    const service = new SafetyRuleService(repo, cameraClient, undefined, cache);

    await service.deleteCameraSafetyConfig(CAM_ID, "admin-1", undefined, undefined, {
      role: ROLES.ADMIN,
    });

    const rulesEvent = published.find((p) => p.channel === "ppe.rules.updated");
    assert.ok(rulesEvent, "Expected ppe.rules.updated event on deleteCameraSafetyConfig");
    assert.equal(rulesEvent!.payload.siteId, SITE_ID);
    assert.equal(rulesEvent!.payload.zoneId, ZONE_ID);
    assert.equal(rulesEvent!.payload.cameraId, CAM_ID);
  });
});
