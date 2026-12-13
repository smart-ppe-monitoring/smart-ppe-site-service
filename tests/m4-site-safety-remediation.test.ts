import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { SiteService } from "../src/modules/site/site.service";
import { SiteRepository } from "../src/modules/site/site.repository";
import { SafetyRuleService } from "../src/modules/safety-rule/safety-rule.service";
import { SafetyRuleCacheService } from "../src/modules/safety-rule/safety-rule-cache.service";
import {
  createSiteSchema,
  createRestrictedAreaSchema,
  updateZoneSchema,
  updateRestrictedAreaSchema,
  forceDeleteQuerySchema,
} from "../src/modules/site/site.validation";
import { maintenanceGuard } from "../src/middlewares/maintenance.middleware";
import { envSchema, envConfig } from "../src/config/env.config";
import { CameraServiceClient } from "../src/clients/camera.client";
import { ERROR_CODE } from "../src/common/errors/error-code";
import { ROLES } from "../src/common/constants/role.constant";
import { PERMISSIONS } from "../src/common/constants/permission.constant";

const SITE_ID = "01950000-0000-7000-8000-000000000001";
const ZONE_ID = "01950000-0000-7000-8000-000000000002";
const CAMERA_ID = "01950000-0000-7000-8000-000000000003";
const MODEL_ID = "01950000-0000-7000-8000-000000000004";

describe("Mục 4 Site & Safety Rule Remediation Tests", () => {
  it("F-01: Migration #2 includes ADD COLUMN IF NOT EXISTS model_version_id before ALTER COLUMN", () => {
    const sqlPath = path.resolve(
      __dirname,
      "../prisma/migrations/20261101200000_add_contact_officers_and_camera_safety_config/migration.sql",
    );
    const sql = fs.readFileSync(sqlPath, "utf-8");
    const addIdx = sql.indexOf('ADD COLUMN IF NOT EXISTS "model_version_id"');
    const alterIdx = sql.indexOf('ALTER COLUMN "model_version_id"');
    assert.ok(addIdx >= 0, "Migration #2 must add model_version_id if missing");
    assert.ok(alterIdx > addIdx, "ADD COLUMN IF NOT EXISTS must precede ALTER COLUMN");
  });

  it("F-08: envSchema rejects empty INTERNAL_SERVICE_TOKEN and HS256 in production", () => {
    const missingToken = envSchema.safeParse({
      NODE_ENV: "production",
      SITE_DATABASE_URL: "postgresql://u:p@ppe-postgres:5432/ppe_site_db",
      CORS_ALLOWED_ORIGINS: "https://fe-ppe.vercel.app",
      AUTH_JWKS_URL: "http://identity-service:9999/.well-known/jwks.json",
      GATEWAY_INTERNAL_SECRET: "g".repeat(32),
      INTERNAL_SERVICE_TOKEN: "",
    });
    assert.equal(missingToken.success, false);

    const hs256 = envSchema.safeParse({
      NODE_ENV: "production",
      JWT_ALGORITHM: "HS256",
      SITE_DATABASE_URL: "postgresql://u:p@ppe-postgres:5432/ppe_site_db",
      CORS_ALLOWED_ORIGINS: "https://fe-ppe.vercel.app",
      AUTH_JWKS_URL: "http://identity-service:9999/.well-known/jwks.json",
      GATEWAY_INTERNAL_SECRET: "g".repeat(32),
      INTERNAL_SERVICE_TOKEN: "i".repeat(32),
    });
    assert.equal(hs256.success, false);
  });

  it("Decision 1: SAFETY_MANAGER is blocked from createSite and deleteSite(force=true)", async () => {
    const mockRepo: any = {
      findSiteByCode: async () => null,
      createSite: async () => ({ id: SITE_ID }),
      findSiteById: async () => ({
        id: SITE_ID,
        name: "S",
        code: "S1",
        status: "ACTIVE",
        _count: { zones: 0, restrictedAreas: 0 },
      }),
      deleteSite: async () => ({ id: SITE_ID }),
    };
    const svc = new SiteService(mockRepo, { recordLog: async () => {} }, new SafetyRuleCacheService());
    const manager = {
      id: "mgr-1",
      role: ROLES.SAFETY_MANAGER,
      siteId: SITE_ID,
      siteIds: [SITE_ID],
      permissions: [PERMISSIONS.PPE_SITE_MANAGE],
    };

    await assert.rejects(
      () => svc.createSite({ name: "S2", code: "S2" }, "mgr-1", manager),
      (err: any) => err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
    );

    await assert.rejects(
      () => svc.deleteSite(SITE_ID, true, "mgr-1", manager),
      (err: any) => err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
    );
  });

  it("Decision 2: SAFETY_MANAGER blocked from changing modelVersionId on site & camera rules", async () => {
    const repo: any = {
      findSiteById: async () => ({ id: SITE_ID, name: "S", code: "S1", status: "ACTIVE" }),
      findSafetyConfigBySiteId: async () => ({
        siteId: SITE_ID,
        modelVersionId: "old-model",
      }),
      findSiteSafetyConfig: async () => ({
        siteId: SITE_ID,
        modelVersionId: "old-model",
      }),
      findCameraSafetyConfig: async () => ({
        cameraId: CAMERA_ID,
        modelVersionId: "old-model",
      }),
      upsertSafetyConfig: async (_id: string, data: any) => ({ siteId: SITE_ID, ...data }),
      upsertSiteSafetyConfig: async (siteId: string, data: any) => ({
        id: "cfg-1",
        siteId,
        confidenceThreshold: data.confidenceThreshold ?? 0.8,
        helmetConfirmationDuration: 2,
        vestConfirmationDuration: 4,
        cooldownDuration: 30,
        enableNoHelmet: true,
        enableNoVest: true,
        enableRestrictedArea: true,
        modelVersionId: "old-model",
        updatedBy: null,
        createdAt: new Date(),
        updatedAt: new Date(),
      }),
      upsertCameraSafetyConfig: async (cameraId: string) => ({
        id: "cam-cfg-1",
        cameraId,
        confidenceThreshold: 0.75,
        helmetConfirmationDuration: 2,
        vestConfirmationDuration: 4,
        cooldownDuration: 30,
        enableNoHelmet: true,
        enableNoVest: true,
        enableRestrictedArea: true,
        modelVersionId: "old-model",
        createdAt: new Date(),
        updatedAt: new Date(),
      }),
      recordAuditLog: async () => {},
    };

    const cameraClient: any = {
      findCameraById: async () => ({ id: CAMERA_ID, siteId: SITE_ID, name: "C1", code: "C1" }),
      notifySiteDeleted: async () => ({ notified: true, affectedCount: 0 }),
      notifyZoneDeleted: async () => ({ notified: true, affectedCount: 0 }),
    };

    const reportingClient: any = {
      findActiveModelVersion: async () => ({ id: MODEL_ID }),
    };

    const siteSvc = new SiteService(
      repo,
      { recordLog: async () => {} },
      new SafetyRuleCacheService(),
      cameraClient,
      reportingClient,
    );
    const ruleSvc = new SafetyRuleService(
      repo,
      cameraClient,
      reportingClient,
      new SafetyRuleCacheService(),
    );

    const manager = {
      id: "mgr-1",
      role: ROLES.SAFETY_MANAGER,
      siteId: SITE_ID,
      siteIds: [SITE_ID],
      permissions: [PERMISSIONS.PPE_SAFETY_CONFIG_MANAGE],
    };

    // Trying to change modelVersionId fails with 403
    await assert.rejects(
      () => siteSvc.updateSafetyConfig(SITE_ID, { modelVersionId: MODEL_ID }, "mgr-1", manager),
      (err: any) => err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
    );
    await assert.rejects(
      () => ruleSvc.updateSiteSafetyConfig(SITE_ID, { modelVersionId: MODEL_ID }, "mgr-1", undefined, manager),
      (err: any) => err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
    );
    await assert.rejects(
      () => ruleSvc.updateCameraSafetyConfig(CAMERA_ID, { modelVersionId: MODEL_ID }, "mgr-1", undefined, undefined, manager),
      (err: any) => err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
    );

    // Updating thresholds without changing modelVersionId succeeds
    const updatedSite = await ruleSvc.updateSiteSafetyConfig(
      SITE_ID,
      { confidenceThreshold: 0.75, modelVersionId: "old-model" },
      "mgr-1",
      undefined,
      manager,
    );
    assert.equal(updatedSite.confidenceThreshold, 0.75);
  });

  it("F-05: updateCameraSafetyConfig & deleteCameraSafetyConfig enforce assertSiteActive", async () => {
    const repo: any = {
      findSiteById: async () => ({ id: SITE_ID, name: "S", code: "S1", status: "ARCHIVED" }),
      recordAuditLog: async () => {},
    };
    const cameraClient: any = {
      findCameraById: async () => ({ id: CAMERA_ID, siteId: SITE_ID, name: "C1", code: "C1" }),
    };
    const svc = new SafetyRuleService(repo, cameraClient, {} as any, new SafetyRuleCacheService());

    await assert.rejects(
      () => svc.updateCameraSafetyConfig(CAMERA_ID, { confidenceThreshold: 0.7 }, "admin-1"),
      (err: any) => err.statusCode === 400 && err.code === ERROR_CODE.INVALID_STATE,
    );
    await assert.rejects(
      () => svc.deleteCameraSafetyConfig(CAMERA_ID, "admin-1"),
      (err: any) => err.statusCode === 400 && err.code === ERROR_CODE.INVALID_STATE,
    );
  });

  it("F-06: deleteZone deletes child restrictedAreas in tx instead of SetNull promotion", async () => {
    const ops: string[] = [];
    const db: any = {
      restrictedArea: {
        deleteMany: (args: any) => {
          ops.push(`ra.deleteMany:${args.where.zoneId}`);
          return { count: 2 };
        },
      },
      zone: {
        delete: (args: any) => {
          ops.push(`zone.delete:${args.where.id}`);
          return { id: args.where.id };
        },
      },
      cameraSyncOutbox: {
        create: () => {
          ops.push("outbox.create");
          return {};
        },
      },
      $transaction: async (items: any[]) => items,
    };

    const repo = new SiteRepository(db);
    const deleted = await repo.deleteZone(ZONE_ID, { zoneId: ZONE_ID, siteId: SITE_ID });
    assert.deepEqual(deleted, { id: ZONE_ID });
    assert.deepEqual(ops, [`ra.deleteMany:${ZONE_ID}`, `zone.delete:${ZONE_ID}`, "outbox.create"]);
  });

  it("F-09 & F-13: Validation accepts nullable zoneId/description & rejects invalid calendar dates", () => {
    assert.equal(
      createSiteSchema.safeParse({ name: "Site", code: "S1", startDate: "2026-99-99" }).success,
      false,
    );
    assert.equal(
      createSiteSchema.safeParse({ name: "Site", code: "S1", endDate: "2026-02-30" }).success,
      false,
    );
    assert.equal(
      createRestrictedAreaSchema.safeParse({
        name: "Danger Area",
        zoneId: null,
        boundary: [
          { x: 0.1, y: 0.1 },
          { x: 0.2, y: 0.1 },
          { x: 0.2, y: 0.2 },
        ],
      }).success,
      true,
    );
    assert.equal(updateZoneSchema.safeParse({ description: null }).success, true);
    assert.equal(updateRestrictedAreaSchema.safeParse({ description: null }).success, true);
    assert.equal(forceDeleteQuerySchema.safeParse({ force: "invalid" }).success, false);
  });

  it("F-10 & F-11: CameraServiceClient falls back to M2M on 403 & clearCache clears both site and camera", async () => {
    const cache = new SafetyRuleCacheService();
    const svc = new SafetyRuleService({} as any, {} as any, {} as any, cache);
    const dummy = { siteId: SITE_ID } as any;
    cache.set(`effective:site:${SITE_ID}`, dummy);
    cache.set(`effective:site:${SITE_ID}:camera:${CAMERA_ID}`, dummy);
    svc.clearCache(SITE_ID, CAMERA_ID);
    assert.equal(cache.get(`effective:site:${SITE_ID}`), null);
    assert.equal(cache.getForCamera(CAMERA_ID), null);

    const origFetch = globalThis.fetch;
    const origToken = envConfig.internalService.token;
    const urls: string[] = [];
    try {
      (envConfig.internalService as any).token = "m2m-token-at-least-32-chars-long!!";
      globalThis.fetch = (async (url: any) => {
        const u = String(url);
        urls.push(u);
        if (u.includes("/internal/lookup")) {
          return new Response(
            JSON.stringify({ data: { id: CAMERA_ID, siteId: SITE_ID, code: "C1" } }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        return new Response("Forbidden", { status: 403 });
      }) as any;

      const client = new CameraServiceClient("http://camera-service:8892");
      const cam = await client.findCameraById(CAMERA_ID, "jwt-without-cam-read");
      assert.equal(cam?.id, CAMERA_ID);
      assert.equal(urls.length, 2);
      assert.ok(urls[1].includes("/internal/lookup"));
    } finally {
      globalThis.fetch = origFetch;
      (envConfig.internalService as any).token = origToken;
    }
  });

  it("F-12: maintenanceGuard rejects ADMIN API Key lacking MAINTENANCE_BYPASS", async () => {
    const guard = maintenanceGuard({ isMaintenanceMode: true });
    const req: any = {
      url: "/api/v1/sites",
      user: { role: ROLES.ADMIN, permissions: [] },
      apiKey: { id: "ak-1", name: "k", prefix: "ak_", permissions: ["PPE_SITE_READ"] },
    };
    let caught: any;
    await guard(req, {} as any, (err?: any) => {
      caught = err;
    });
    assert.equal(caught?.statusCode, 503);
    assert.equal(caught?.code, ERROR_CODE.SYSTEM_MAINTENANCE);
  });
});
