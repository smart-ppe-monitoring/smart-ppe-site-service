import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createSiteSchema, updateSiteSchema } from "../src/modules/site/site.validation";
import {
  updateCameraSafetyConfigSchema,
  updateSiteSafetyConfigSchema,
  effectiveSafetyConfigQuerySchema,
} from "../src/modules/safety-rule/safety-rule.validation";
import { updateSiteSafetyConfigSchema as updateSiteRouteSafetyConfigSchema } from "../src/modules/site/site.validation";
import { SafetyRuleService } from "../src/modules/safety-rule/safety-rule.service";
import { SafetyRuleCacheService } from "../src/modules/safety-rule/safety-rule-cache.service";
import { CONFIG_RESOLUTION_SOURCE } from "../src/modules/safety-rule/safety-rule.constant";
import { CameraServiceClient } from "../src/clients/camera.client";

describe("Camera Safety Config & Contact Officers Suite", () => {
  // ── 1. Contact Officers Schema Validation ──────────────────────────────────
  describe("1. Site Contact Officers Validation", () => {
    it("should accept site creation payload with contactOfficers", () => {
      const payload = {
        name: "Công trường Vinhomes Green Bay",
        code: "VH-GB-01",
        contactPerson: "Nguyễn Văn An",
        contactPhone: "0901234567",
        contactOfficers: [
          {
            name: "Nguyễn Văn An",
            role: "Trưởng ban An toàn",
            phone: "0901234567",
            email: "an.nguyen@example.com",
            isPrimary: true,
          },
          {
            name: "Trần Thị Bình",
            role: "Kỹ sư HSE",
            phone: "0912345678",
            email: "binh.tran@example.com",
            isPrimary: false,
          },
        ],
      };

      const result = createSiteSchema.safeParse(payload);
      assert.equal(result.success, true);
      if (result.success) {
        assert.equal(result.data.contactOfficers?.length, 2);
        assert.equal(result.data.contactOfficers?.[0].name, "Nguyễn Văn An");
        assert.equal(result.data.contactOfficers?.[0].isPrimary, true);
      }
    });

    it("should reject contactOfficers with invalid phone or email", () => {
      const invalidPayload = {
        name: "Công trường Test",
        code: "CT-TEST",
        contactOfficers: [
          {
            name: "Lê Văn C",
            role: "HSE",
            phone: "invalid-phone",
            email: "invalid-email",
          },
        ],
      };

      const result = createSiteSchema.safeParse(invalidPayload);
      assert.equal(result.success, false);
    });

    it("should allow partial update of contactOfficers in updateSiteSchema", () => {
      const updatePayload = {
        contactPerson: "Đỗ Minh Đức",
        contactOfficers: [
          {
            name: "Đỗ Minh Đức",
            role: "Giám sát viên",
            phone: "0987654321",
          },
        ],
      };

      const result = updateSiteSchema.safeParse(updatePayload);
      assert.equal(result.success, true);
    });

    it("should reject contactOfficers array exceeding 50 items (DoS prevention)", () => {
      const officers = Array.from({ length: 51 }, (_, i) => ({
        name: `Officer ${i}`,
        phone: "0901234567",
      }));

      const result = createSiteSchema.safeParse({
        name: "Công trường Large",
        code: "CT-LARGE",
        contactOfficers: officers,
      });

      assert.equal(result.success, false);
    });

    it("should reject phones array exceeding 10 items (DoS prevention)", () => {
      const phones = Array.from({ length: 11 }, () => "0901234567");

      const result = createSiteSchema.safeParse({
        name: "Công trường Phone DoS",
        code: "CT-PHONE",
        contactOfficers: [
          {
            name: "Officer",
            phones,
          },
        ],
      });

      assert.equal(result.success, false);
    });
  });

  // ── 2. Camera Safety Config Schemas ───────────────────────────────────────
  describe("2. Safety Config Float Duration & AI Thresholds", () => {
    it("should accept float confirmationDuration in updateCameraSafetyConfigSchema", () => {
      const payload = {
        confidenceThreshold: 0.55,
        confirmationDuration: 4.0,
        cooldownDuration: 30,
        enableNoHelmet: true,
        enableNoVest: false,
        modelVersionId: "best.pt",
      };

      const result = updateCameraSafetyConfigSchema.safeParse(payload);
      assert.equal(result.success, true);
      if (result.success) {
        assert.equal(result.data.confirmationDuration, 4.0);
        assert.equal(result.data.confidenceThreshold, 0.55);
        assert.equal(result.data.modelVersionId, "best.pt");
      }
    });

    it("should accept fractional seconds like 1.5s in updateSiteSafetyConfigSchema", () => {
      const payload = {
        confirmationDuration: 1.5,
        confidenceThreshold: 0.6,
        modelVersionId: "yolo11n-ppe-v2",
      };

      const result = updateSiteSafetyConfigSchema.safeParse(payload);
      assert.equal(result.success, true);
      if (result.success) {
        assert.equal(result.data.confirmationDuration, 1.5);
        assert.equal(result.data.modelVersionId, "yolo11n-ppe-v2");
      }
    });

    it("should reject modelVersionId containing path traversal or illegal characters", () => {
      const pathTraversal = {
        modelVersionId: "../../etc/passwd",
      };
      assert.equal(updateCameraSafetyConfigSchema.safeParse(pathTraversal).success, false);
      assert.equal(updateSiteSafetyConfigSchema.safeParse(pathTraversal).success, false);

      const illegalChars = {
        modelVersionId: "model;rm -rf /",
      };
      assert.equal(updateCameraSafetyConfigSchema.safeParse(illegalChars).success, false);
    });
  });

  // ── 3. SafetyRuleService Camera Override & Resolution ─────────────────────
  describe("3. Camera Safety Config Layered Resolution & Hardware Merging", () => {
    it("should resolve camera override with hardware config (roiPolygon, captureFps, motionSensitivity)", async () => {
      const mockCameraClient = {
        findCameraById: async (id: string) => ({
          id,
          siteId: "site-1",
          name: "CAM-01 Entrance",
          code: "CAM-01",
          zoneId: "zone-1",
          status: "ACTIVE",
        }),
        findCameraConfig: async (id: string) => ({
          id: `hw-${id}`,
          cameraId: id,
          captureFps: 15,
          roiPolygon: [
            { x: 10, y: 10 },
            { x: 100, y: 10 },
            { x: 100, y: 100 },
            { x: 10, y: 100 },
          ],
          motionSensitivity: 80,
        }),
      };

      const mockReportingClient = {
        findActiveModelVersion: async (id?: string | null) =>
          id
            ? {
                id,
                name: "YOLO11m-PPE (best.pt)",
                weightsFile: "best.pt",
                isActive: true,
              }
            : null,
      };

      // Mock repo có CameraSafetyConfig riêng trong Site DB (Cách 1)
      const mockRepo = {
        findSiteById: async (id: string) => ({
          id,
          name: "Site Alpha",
          code: "SITE-ALPHA",
        }),
        findSiteSafetyConfig: async (siteId: string) => ({
          siteId,
          confidenceThreshold: 0.8,
          confirmationDuration: 3.0,
          cooldownDuration: 30,
          enableNoHelmet: true,
          enableNoVest: true,
          enableRestrictedArea: true,
          modelVersionId: "default.pt",
        }),
        findCameraSafetyConfig: async (cameraId: string) => ({
          id: "cam-safety-1",
          cameraId,
          confidenceThreshold: 0.55,
          confirmationDuration: 4.0,
          cooldownDuration: 25,
          enableNoHelmet: true,
          enableNoVest: false, // Override: Không kiểm tra áo ở camera này
          enableRestrictedArea: null,
          modelVersionId: "best.pt",
        }),
        findRestrictedAreas: async () => [],
      };

      const cache = new SafetyRuleCacheService();
      const service = new SafetyRuleService(
        mockRepo as any,
        mockCameraClient as any,
        mockReportingClient as any,
        cache,
      );

      const effective = await service.getEffectiveConfig({
        siteId: "site-1",
        cameraId: "cam-1",
      });

      // 1. Kiểm tra ưu tiên Camera Override
      assert.equal(effective.source, CONFIG_RESOLUTION_SOURCE.CAMERA_OVERRIDE);
      assert.equal(effective.confidenceThreshold, 0.55);
      assert.equal(effective.confirmationDuration, 4.0);
      assert.equal(effective.cooldownDuration, 25);
      assert.equal(effective.rules.enableNoHelmet, true);
      assert.equal(effective.rules.enableNoVest, false); // Đã override tắt kiểm tra áo!
      assert.equal(effective.rules.enableRestrictedArea, true); // Kế thừa từ site
      assert.equal(effective.modelVersion?.id, "best.pt");

      // 2. Kiểm tra thông tin phần cứng stream được merge đầy đủ
      assert.equal(effective.captureFps, 15);
      assert.equal(effective.motionSensitivity, 80);
      assert.ok(Array.isArray(effective.roiPolygon));
      assert.equal(effective.roiPolygon.length, 4);
    });

    it("should fallback to Site Level safety config when camera has no override", async () => {
      const mockCameraClient = {
        findCameraById: async (id: string) => ({
          id,
          siteId: "site-2",
          name: "CAM-02 Gate",
          code: "CAM-02",
          zoneId: null,
          status: "ACTIVE",
        }),
        findCameraConfig: async (id: string) => ({
          id: `hw-${id}`,
          cameraId: id,
          captureFps: 10,
          roiPolygon: null,
          motionSensitivity: 75,
        }),
      };

      const mockReportingClient = {
        findActiveModelVersion: async () => null,
      };

      const mockRepo = {
        findSiteById: async (id: string) => ({
          id,
          name: "Site Beta",
          code: "SITE-BETA",
        }),
        findSiteSafetyConfig: async (siteId: string) => ({
          siteId,
          confidenceThreshold: 0.7,
          confirmationDuration: 2.5,
          cooldownDuration: 40,
          enableNoHelmet: true,
          enableNoVest: true,
          enableRestrictedArea: false,
          modelVersionId: null,
        }),
        findCameraSafetyConfig: async () => null, // Không có override
        findRestrictedAreas: async () => [],
      };

      const cache = new SafetyRuleCacheService();
      const service = new SafetyRuleService(
        mockRepo as any,
        mockCameraClient as any,
        mockReportingClient as any,
        cache,
      );

      const effective = await service.getEffectiveConfig({
        siteId: "site-2",
        cameraId: "cam-2",
      });

      assert.equal(effective.source, CONFIG_RESOLUTION_SOURCE.SITE_LEVEL);
      assert.equal(effective.confidenceThreshold, 0.7);
      assert.equal(effective.confirmationDuration, 2.5);
      assert.equal(effective.cooldownDuration, 40);
      assert.equal(effective.rules.enableNoHelmet, true);
      assert.equal(effective.rules.enableNoVest, true);
      assert.equal(effective.rules.enableRestrictedArea, false);
      assert.equal(effective.captureFps, 10);
      assert.equal(effective.motionSensitivity, 75);
    });
  });

  // ── 4. Issue #3: Independent helmetConfirmationDuration & vestConfirmationDuration ──
  describe("4. Independent helmetConfirmationDuration & vestConfirmationDuration (Issue #3)", () => {
    it("should validate helmetConfirmationDuration, vestConfirmationDuration, and legacy confirmationDuration across schemas", () => {
      assert.equal(
        updateSiteSafetyConfigSchema.safeParse({
          helmetConfirmationDuration: 2.0,
          vestConfirmationDuration: 4.5,
        }).success,
        true,
      );
      assert.equal(
        updateSiteSafetyConfigSchema.safeParse({
          confirmationDuration: 2.0,
          vestConfirmationDuration: 4.5,
        }).success,
        true,
      );
      assert.equal(
        updateSiteSafetyConfigSchema.safeParse({
          vestConfirmationDuration: 6.0,
        }).success,
        true,
      );
      assert.equal(
        updateSiteRouteSafetyConfigSchema.safeParse({
          helmetConfirmationDuration: 2.5,
          vestConfirmationDuration: 4.0,
        }).success,
        true,
      );
      assert.equal(
        updateCameraSafetyConfigSchema.safeParse({
          helmetConfirmationDuration: 2.0,
          vestConfirmationDuration: null,
        }).success,
        true,
      );

      // Out-of-range checks (< 1 or > 60)
      assert.equal(
        updateSiteSafetyConfigSchema.safeParse({
          helmetConfirmationDuration: 0.5,
        }).success,
        false,
      );
      assert.equal(
        updateSiteSafetyConfigSchema.safeParse({
          vestConfirmationDuration: 0.5,
        }).success,
        false,
      );
      assert.equal(
        updateSiteRouteSafetyConfigSchema.safeParse({
          vestConfirmationDuration: 61,
        }).success,
        false,
      );
      assert.equal(
        updateCameraSafetyConfigSchema.safeParse({
          vestConfirmationDuration: 61,
        }).success,
        false,
      );
    });

    it("getSystemDefault should return independent helmetConfirmationDuration (2s), vestConfirmationDuration (4s), and alias confirmationDuration (2s)", () => {
      const service = new SafetyRuleService(
        {} as any,
        {} as any,
        {} as any,
        new SafetyRuleCacheService(),
      );
      const defaults = service.getSystemDefault();
      assert.equal(defaults.helmetConfirmationDuration, 2);
      assert.equal(defaults.confirmationDuration, 2);
      assert.equal(defaults.vestConfirmationDuration, 4);
      assert.equal(defaults.source, CONFIG_RESOLUTION_SOURCE.SYSTEM_DEFAULT);
    });

    it("should store and return independent helmetConfirmationDuration & vestConfirmationDuration for site and camera configs", async () => {
      const now = new Date();
      let siteUpsertData: any = null;
      let camUpsertData: any = null;

      const mockRepo = {
        findSiteById: async (id: string) => ({ id, name: "Site A", code: "SA" }),
        findSiteSafetyConfig: async () => null,
        upsertSiteSafetyConfig: async (siteId: string, data: any) => {
          siteUpsertData = data;
          const helmetVal =
            data.helmetConfirmationDuration !== undefined
              ? data.helmetConfirmationDuration
              : (data.confirmationDuration ?? 2);
          return {
            id: "site-cfg-1",
            siteId,
            confidenceThreshold: data.confidenceThreshold ?? 0.8,
            helmetConfirmationDuration: helmetVal,
            vestConfirmationDuration: data.vestConfirmationDuration ?? 4,
            cooldownDuration: data.cooldownDuration ?? 30,
            enableNoHelmet: true,
            enableNoVest: true,
            enableRestrictedArea: true,
            modelVersionId: null,
            updatedBy: null,
            createdAt: now,
            updatedAt: now,
          };
        },
        findCameraSafetyConfig: async (cameraId: string) => ({
          id: "cam-cfg-1",
          cameraId,
          confidenceThreshold: null,
          helmetConfirmationDuration: 2.0,
          vestConfirmationDuration: null,
          cooldownDuration: null,
          enableNoHelmet: null,
          enableNoVest: null,
          enableRestrictedArea: null,
          modelVersionId: null,
          createdAt: now,
          updatedAt: now,
        }),
        upsertCameraSafetyConfig: async (cameraId: string, data: any) => {
          camUpsertData = data;
          const helmetVal =
            data.helmetConfirmationDuration !== undefined
              ? data.helmetConfirmationDuration
              : (data.confirmationDuration ?? null);
          return {
            id: "cam-cfg-1",
            cameraId,
            confidenceThreshold: data.confidenceThreshold ?? null,
            helmetConfirmationDuration: helmetVal,
            vestConfirmationDuration: data.vestConfirmationDuration ?? null,
            cooldownDuration: data.cooldownDuration ?? null,
            enableNoHelmet: data.enableNoHelmet ?? null,
            enableNoVest: data.enableNoVest ?? null,
            enableRestrictedArea: data.enableRestrictedArea ?? null,
            modelVersionId: data.modelVersionId ?? null,
            createdAt: now,
            updatedAt: now,
          };
        },
        recordAuditLog: async () => {},
      };

      const mockCameraClient = {
        findCameraById: async (id: string) => ({
          id,
          siteId: "site-1",
          name: "CAM-01",
          code: "CAM-01",
        }),
        findCameraConfig: async () => null,
      };

      const service = new SafetyRuleService(
        mockRepo as any,
        mockCameraClient as any,
        { findActiveModelVersion: async () => null } as any,
        new SafetyRuleCacheService(),
      );

      const provisioned = await service.getSiteSafetyConfig("site-1");
      assert.equal(provisioned.helmetConfirmationDuration, 2);
      assert.equal(provisioned.confirmationDuration, 2);
      assert.equal(provisioned.vestConfirmationDuration, 4);
      assert.equal(siteUpsertData.helmetConfirmationDuration, 2);
      assert.equal(siteUpsertData.vestConfirmationDuration, 4);

      const updatedSite = await service.updateSiteSafetyConfig("site-1", {
        helmetConfirmationDuration: 2.5,
        vestConfirmationDuration: 5.5,
      });
      assert.equal(updatedSite.helmetConfirmationDuration, 2.5);
      assert.equal(updatedSite.confirmationDuration, 2.5);
      assert.equal(updatedSite.vestConfirmationDuration, 5.5);

      // Legacy alias precedence: helmetConfirmationDuration wins over confirmationDuration if both sent
      const precedenceSite = await service.updateSiteSafetyConfig("site-1", {
        helmetConfirmationDuration: 3.5,
        confirmationDuration: 9.0,
        vestConfirmationDuration: 6.0,
      });
      assert.equal(precedenceSite.helmetConfirmationDuration, 3.5);
      assert.equal(precedenceSite.confirmationDuration, 3.5);
      assert.equal(precedenceSite.vestConfirmationDuration, 6.0);

      const camCfg = await service.getCameraSafetyConfig("cam-1");
      assert.equal(camCfg.helmetConfirmationDuration, 2.0);
      assert.equal(camCfg.confirmationDuration, 2.0);
      assert.equal(camCfg.vestConfirmationDuration, null);

      const updatedCam = await service.updateCameraSafetyConfig("cam-1", {
        helmetConfirmationDuration: 2.0,
        vestConfirmationDuration: 4.0,
      });
      assert.equal(camUpsertData.helmetConfirmationDuration, 2.0);
      assert.equal(camUpsertData.vestConfirmationDuration, 4.0);
      assert.equal(updatedCam.helmetConfirmationDuration, 2.0);
      assert.equal(updatedCam.confirmationDuration, 2.0);
      assert.equal(updatedCam.vestConfirmationDuration, 4.0);
    });

    it("getEffectiveConfig should resolve helmetConfirmationDuration, vestConfirmationDuration, and alias confirmationDuration independently across all fallback tiers", async () => {
      const makeService = (siteConfig: any, cameraSafety: any) =>
        new SafetyRuleService(
          {
            findSiteById: async (id: string) => ({
              id,
              name: "Site X",
              code: "SX",
            }),
            findSiteSafetyConfig: async () => siteConfig,
            findCameraSafetyConfig: async () => cameraSafety,
            findRestrictedAreas: async () => [],
          } as any,
          {
            findCameraById: async (id: string) => ({
              id,
              siteId: "site-1",
              name: "CAM-01",
              code: "CAM-01",
              zoneId: null,
            }),
            findCameraConfig: async () => null,
          } as any,
          { findActiveModelVersion: async () => null } as any,
          new SafetyRuleCacheService(),
        );

      // 1. System default (no site config, no camera override)
      const sysEffective = await makeService(null, null).getEffectiveConfig({
        siteId: "site-1",
      });
      assert.equal(sysEffective.source, CONFIG_RESOLUTION_SOURCE.SYSTEM_DEFAULT);
      assert.equal(sysEffective.helmetConfirmationDuration, 2);
      assert.equal(sysEffective.confirmationDuration, 2);
      assert.equal(sysEffective.vestConfirmationDuration, 4);

      // 2. Site level (no camera override)
      const siteEffective = await makeService(
        {
          siteId: "site-1",
          confidenceThreshold: 0.8,
          helmetConfirmationDuration: 2.5,
          vestConfirmationDuration: 5.0,
          cooldownDuration: 30,
          enableNoHelmet: true,
          enableNoVest: true,
          enableRestrictedArea: true,
        },
        null,
      ).getEffectiveConfig({ siteId: "site-1", cameraId: "cam-1" });
      assert.equal(siteEffective.source, CONFIG_RESOLUTION_SOURCE.SITE_LEVEL);
      assert.equal(siteEffective.helmetConfirmationDuration, 2.5);
      assert.equal(siteEffective.confirmationDuration, 2.5);
      assert.equal(siteEffective.vestConfirmationDuration, 5.0);

      // 3. Backward compatibility: legacy client only sends confirmationDuration: 2.0, vestConfirmationDuration: null
      const legacyEffective = await makeService(
        {
          siteId: "site-1",
          confidenceThreshold: 0.8,
          helmetConfirmationDuration: 3.0,
          vestConfirmationDuration: 5.0,
          cooldownDuration: 30,
          enableNoHelmet: true,
          enableNoVest: true,
          enableRestrictedArea: true,
        },
        {
          id: "cam-cfg-legacy",
          cameraId: "cam-1",
          confirmationDuration: 2.0,
          vestConfirmationDuration: null,
        },
      ).getEffectiveConfig({ siteId: "site-1", cameraId: "cam-1" });
      assert.equal(legacyEffective.source, CONFIG_RESOLUTION_SOURCE.CAMERA_OVERRIDE);
      assert.equal(legacyEffective.helmetConfirmationDuration, 2.0);
      assert.equal(legacyEffective.confirmationDuration, 2.0);
      assert.equal(legacyEffective.vestConfirmationDuration, 5.0); // Not overwritten to 2.0!

      // 4. Camera overrides only vestConfirmationDuration (helmetConfirmationDuration stays inherited from site)
      const vestOnlyOverride = await makeService(
        {
          siteId: "site-1",
          confidenceThreshold: 0.8,
          helmetConfirmationDuration: 2.5,
          vestConfirmationDuration: 4.0,
          cooldownDuration: 30,
          enableNoHelmet: true,
          enableNoVest: true,
          enableRestrictedArea: true,
        },
        {
          id: "cam-cfg-vest",
          cameraId: "cam-1",
          helmetConfirmationDuration: null,
          vestConfirmationDuration: 6.0,
        },
      ).getEffectiveConfig({ siteId: "site-1", cameraId: "cam-1" });
      assert.equal(vestOnlyOverride.source, CONFIG_RESOLUTION_SOURCE.CAMERA_OVERRIDE);
      assert.equal(vestOnlyOverride.helmetConfirmationDuration, 2.5);
      assert.equal(vestOnlyOverride.confirmationDuration, 2.5);
      assert.equal(vestOnlyOverride.vestConfirmationDuration, 6.0);

      // 5. Camera saves Helmet 2.0s and Vest 4.0s simultaneously (FE /cameras/[id] flow)
      const bothEffective = await makeService(
        {
          siteId: "site-1",
          confidenceThreshold: 0.8,
          helmetConfirmationDuration: 3.0,
          vestConfirmationDuration: 5.0,
          cooldownDuration: 30,
          enableNoHelmet: true,
          enableNoVest: true,
          enableRestrictedArea: true,
        },
        {
          id: "cam-cfg-both",
          cameraId: "cam-1",
          helmetConfirmationDuration: 2.0,
          vestConfirmationDuration: 4.0,
        },
      ).getEffectiveConfig({ siteId: "site-1", cameraId: "cam-1" });
      assert.equal(bothEffective.source, CONFIG_RESOLUTION_SOURCE.CAMERA_OVERRIDE);
      assert.equal(bothEffective.helmetConfirmationDuration, 2.0);
      assert.equal(bothEffective.confirmationDuration, 2.0);
      assert.equal(bothEffective.vestConfirmationDuration, 4.0);
    });

    it("CameraServiceClient.upsertCameraSafetyConfig should forward and return helmetConfirmationDuration, vestConfirmationDuration, and alias", async () => {
      const originalFetch = global.fetch;
      let capturedBody: any = null;

      global.fetch = (async (_url: any, init?: any) => {
        capturedBody = JSON.parse(init?.body || "{}");
        return new Response(
          JSON.stringify({
            data: {
              id: "cfg-cam-1",
              cameraId: "cam-1",
              helmetConfirmationDuration: capturedBody.helmetConfirmationDuration,
              confirmationDuration: capturedBody.confirmationDuration,
              vestConfirmationDuration: capturedBody.vestConfirmationDuration,
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }) as typeof fetch;

      try {
        const client = new CameraServiceClient("http://camera-service:8892");
        const result = await client.upsertCameraSafetyConfig("cam-1", {
          helmetConfirmationDuration: 2.0,
          vestConfirmationDuration: 4.0,
        });
        assert.equal(capturedBody.helmetConfirmationDuration, 2.0);
        assert.equal(capturedBody.confirmationDuration, 2.0);
        assert.equal(capturedBody.vestConfirmationDuration, 4.0);
        assert.equal(result?.helmetConfirmationDuration, 2.0);
        assert.equal(result?.confirmationDuration, 2.0);
        assert.equal(result?.vestConfirmationDuration, 4.0);
      } finally {
        global.fetch = originalFetch;
      }
    });
  });
});

