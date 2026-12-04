import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { SiteService } from "../src/modules/site/site.service";
import { SiteRepository } from "../src/modules/site/site.repository";
import { SafetyRuleService } from "../src/modules/safety-rule/safety-rule.service";
import {
  CAMERA_SYNC_EVENT,
  CAMERA_SYNC_STATUS,
  CameraSyncOutboxRelay,
  INITIAL_CAMERA_SYNC_GRACE_MS,
} from "../src/modules/site/camera-sync.outbox";
import { ReportingServiceClient } from "../src/clients/reporting.client";
import { envConfig } from "../src/config/env.config";
import { GATEWAY_HEADERS } from "../src/common/constants/gateway.constant";
import { AUDIT_ACTION } from "../src/common/constants/audit-log.constant";
import { ERROR_CODE } from "../src/common/errors/error-code";

const SITE_ID = "018f28a3-9b81-7000-8000-111111111111";
const ZONE_ID = "018f28a3-9b81-7000-8000-222222222222";
const CAMERA_ID = "018f28a3-9b81-7000-8000-333333333333";
const MODEL_ID = "018f28a3-9b81-7000-8000-444444444444";

const noopCache: any = { invalidateSite: () => {}, invalidateCamera: () => {} };

function isInvalidState(err: any) {
  assert.equal(err.statusCode, 400);
  assert.equal(err.code, ERROR_CODE.INVALID_STATE);
  return true;
}

describe("Issue #4: Re-verify Part 4 (CameraConfig reset, Site guards & durable camera cascade)", () => {
  describe("Item 1: deleteCameraSafetyConfig must not wipe camera-service CameraConfig", () => {
    it("deletes only local CameraSafetyConfig and never calls DELETE /cameras/:id/config", async () => {
      const deletedLocal: string[] = [];
      let remoteClearCalls = 0;
      const repo: any = {
        deleteCameraSafetyConfig: async (id: string) => {
          deletedLocal.push(id);
        },
        recordAuditLog: async () => {},
      };
      const cameraClient: any = {
        findCameraById: async () => ({ id: CAMERA_ID, siteId: SITE_ID, name: "Cam", code: "C1" }),
        clearCameraSafetyConfig: async () => {
          remoteClearCalls++;
          return true;
        },
      };
      const service = new SafetyRuleService(repo, cameraClient, {} as any, noopCache);

      await service.deleteCameraSafetyConfig(CAMERA_ID, "admin-1", undefined, "user-jwt");

      assert.deepEqual(deletedLocal, [CAMERA_ID]);
      assert.equal(remoteClearCalls, 0);
    });
  });

  describe("Item 2 & 3: Site Safety Config endpoints share assertSiteActive + modelVersionId validation + audit", () => {
    it("PUT /safety-rules/sites/:siteId rejects non-active site and forwards user token to findActiveModelVersion", async () => {
      const tokens: Array<string | undefined> = [];
      let siteStatus = "ARCHIVED";
      const repo: any = {
        findSiteById: async () => ({ id: SITE_ID, name: "S", code: "S1", status: siteStatus }),
        upsertSiteSafetyConfig: async () => ({
          id: "cfg-1",
          siteId: SITE_ID,
          confidenceThreshold: 0.8,
          helmetConfirmationDuration: 2,
          vestConfirmationDuration: 4,
          cooldownDuration: 30,
          enableNoHelmet: true,
          enableNoVest: true,
          enableRestrictedArea: true,
          modelVersionId: MODEL_ID,
          updatedBy: "admin-1",
          createdAt: new Date(),
          updatedAt: new Date(),
        }),
        recordAuditLog: async () => {},
      };
      const reportingClient: any = {
        findActiveModelVersion: async (_id: string, token?: string) => {
          tokens.push(token);
          return { id: MODEL_ID };
        },
      };
      const service = new SafetyRuleService(repo, {} as any, reportingClient, noopCache);

      await assert.rejects(
        () => service.updateSiteSafetyConfig(SITE_ID, { modelVersionId: MODEL_ID }, "admin-1"),
        isInvalidState,
      );
      assert.equal(tokens.length, 0);

      siteStatus = "ACTIVE";
      const res = await service.updateSiteSafetyConfig(
        SITE_ID,
        { modelVersionId: MODEL_ID },
        "admin-1",
        undefined,
        undefined,
        "user-jwt",
      );
      assert.equal(res.modelVersionId, MODEL_ID);
      assert.deepEqual(tokens, ["user-jwt"]);
    });

    it("PUT /sites/:id/safety-config validates modelVersionId with user token and records UPDATE_PPE_SAFETY_CONFIG audit", async () => {
      const tokens: Array<string | undefined> = [];
      const audits: any[] = [];
      let upserts = 0;
      let modelExists = false;
      const repo: any = {
        findSiteById: async () => ({ id: SITE_ID, name: "S", code: "S1", status: "ACTIVE" }),
        upsertSafetyConfig: async (siteId: string, data: any) => {
          upserts++;
          return { siteId, ...data };
        },
      };
      const reportingClient: any = {
        findActiveModelVersion: async (_id: string, token?: string) => {
          tokens.push(token);
          return modelExists ? { id: MODEL_ID } : null;
        },
      };
      const service = new SiteService(
        repo,
        { recordLog: async (entry: any) => audits.push(entry) },
        noopCache,
        undefined,
        reportingClient,
      );

      await assert.rejects(
        () => service.updateSafetyConfig(SITE_ID, { modelVersionId: MODEL_ID }, "admin-1", undefined, "user-jwt"),
        (err: any) => {
          assert.equal(err.statusCode, 404);
          assert.equal(err.code, ERROR_CODE.NOT_FOUND);
          return true;
        },
      );
      assert.equal(upserts, 0);

      modelExists = true;
      await service.updateSafetyConfig(SITE_ID, { modelVersionId: MODEL_ID }, "admin-1", undefined, "user-jwt");
      assert.equal(upserts, 1);
      assert.deepEqual(tokens, ["user-jwt", "user-jwt"]);
      assert.equal(audits.length, 1);
      assert.equal(audits[0].action, AUDIT_ACTION.UPDATE_PPE_SAFETY_CONFIG);
      assert.equal(audits[0].targetId, SITE_ID);
      assert.equal(audits[0].actorId, "admin-1");
    });

    it("updateZone, deleteZone, updateRestrictedArea, deleteRestrictedArea reject non-active sites", async () => {
      let mutations = 0;
      const completedSite = { id: SITE_ID, name: "S", code: "S1", status: "COMPLETED" };
      const repo: any = {
        findZoneById: async () => ({ id: ZONE_ID, siteId: SITE_ID, site: completedSite, restrictedAreas: [] }),
        findRestrictedAreaById: async () => ({ id: "ra-1", siteId: SITE_ID, site: completedSite }),
        findZoneByCode: async () => null,
        updateZone: async () => { mutations++; },
        deleteZone: async () => { mutations++; },
        updateRestrictedArea: async () => { mutations++; },
        deleteRestrictedArea: async () => { mutations++; },
      };
      const service = new SiteService(repo, { recordLog: async () => {} }, noopCache, {
        notifySiteDeleted: async () => ({ notified: true, affectedCount: 0 }),
        notifyZoneDeleted: async () => ({ notified: true, affectedCount: 0 }),
      });

      await assert.rejects(() => service.updateZone(ZONE_ID, { name: "Z2" }), isInvalidState);
      await assert.rejects(() => service.deleteZone(ZONE_ID, true), isInvalidState);
      await assert.rejects(() => service.updateRestrictedArea("ra-1", { name: "RA2" }), isInvalidState);
      await assert.rejects(() => service.deleteRestrictedArea("ra-1"), isInvalidState);
      assert.equal(mutations, 0);
    });
  });

  describe("Item 4: durable camera-service cascade via camera_sync_outbox", () => {
    it("SiteRepository.deleteSite/deleteZone persist outbox event in the same transaction", async () => {
      const ops: string[] = [];
      const outboxRows: any[] = [];
      const db: any = {
        site: { delete: (args: any) => { ops.push("site.delete"); return { id: args.where.id }; } },
        zone: { delete: (args: any) => { ops.push("zone.delete"); return { id: args.where.id }; } },
        cameraSyncOutbox: {
          create: (args: any) => {
            ops.push("outbox.create");
            outboxRows.push(args.data);
            return args.data;
          },
        },
        $transaction: async (items: any[]) => {
          ops.push("tx");
          return items;
        },
      };
      const repo = new SiteRepository(db);

      const before = Date.now();
      const deleted = await repo.deleteSite(SITE_ID, { siteId: SITE_ID, reason: "SITE_FORCE_DELETED" });
      assert.deepEqual(deleted, { id: SITE_ID });
      await repo.deleteZone(ZONE_ID, { zoneId: ZONE_ID, siteId: SITE_ID });

      assert.deepEqual(ops, ["site.delete", "outbox.create", "tx", "zone.delete", "outbox.create", "tx"]);
      assert.equal(outboxRows[0].eventType, CAMERA_SYNC_EVENT.SITE_DELETED);
      assert.equal(outboxRows[0].aggregateId, SITE_ID);
      assert.ok(outboxRows[0].nextAttemptAt instanceof Date);
      assert.ok(outboxRows[0].nextAttemptAt.getTime() >= before + INITIAL_CAMERA_SYNC_GRACE_MS);
      assert.equal(outboxRows[1].eventType, CAMERA_SYNC_EVENT.ZONE_DELETED);
      assert.equal(outboxRows[1].aggregateId, ZONE_ID);
      assert.ok(outboxRows[1].nextAttemptAt instanceof Date);
      assert.ok(outboxRows[1].nextAttemptAt.getTime() >= before + INITIAL_CAMERA_SYNC_GRACE_MS);
    });

    it("SiteRepository.updateCameraSyncEvent updates only PENDING rows to prevent DELIVERED overwrite", async () => {
      const updateManyCalls: any[] = [];
      const db: any = {
        cameraSyncOutbox: {
          updateMany: async (args: any) => {
            updateManyCalls.push(args);
            return { count: 0 };
          },
        },
      };
      const repo = new SiteRepository(db);

      await repo.updateCameraSyncEvent("o-1", {
        status: CAMERA_SYNC_STATUS.PENDING,
        attempts: 1,
        nextAttemptAt: new Date("2026-12-04T10:01:00.000Z"),
        lastError: "timeout",
      });

      assert.equal(updateManyCalls.length, 1);
      assert.deepEqual(updateManyCalls[0].where, {
        id: "o-1",
        status: CAMERA_SYNC_STATUS.PENDING,
      });
    });

    it("SiteService marks outbox delivered only when camera-service acknowledged the cascade", async () => {
      const delivered: Array<[string, string]> = [];
      const repoPayloads: any[] = [];
      let notified = false;
      const repo: any = {
        findSiteById: async () => ({
          id: SITE_ID,
          code: "S1",
          name: "S",
          status: "ACTIVE",
          _count: { zones: 0, restrictedAreas: 0 },
        }),
        deleteSite: async (id: string, payload: any) => {
          repoPayloads.push(payload);
          return { id };
        },
        markCameraSyncDelivered: async (eventType: string, aggregateId: string) => {
          delivered.push([eventType, aggregateId]);
        },
      };
      const cameraClient: any = {
        notifySiteDeleted: async () => ({ notified, affectedCount: 0 }),
        notifyZoneDeleted: async () => ({ notified, affectedCount: 0 }),
      };
      const service = new SiteService(repo, { recordLog: async () => {} }, noopCache, cameraClient);

      await service.deleteSite(SITE_ID, true, "admin-1");
      assert.equal(repoPayloads[0].siteId, SITE_ID);
      assert.equal(repoPayloads[0].reason, "SITE_FORCE_DELETED");
      assert.equal(delivered.length, 0);

      notified = true;
      await service.deleteSite(SITE_ID, true, "admin-1");
      assert.deepEqual(delivered, [[CAMERA_SYNC_EVENT.SITE_DELETED, SITE_ID]]);
    });

    it("CameraSyncOutboxRelay delivers due events, backs off on failure, and marks FAILED after maxAttempts", async () => {
      const updates: any[] = [];
      const due = [
        { id: "o-1", eventType: CAMERA_SYNC_EVENT.SITE_DELETED, aggregateId: SITE_ID, payload: { siteId: SITE_ID }, attempts: 0 },
        { id: "o-2", eventType: CAMERA_SYNC_EVENT.ZONE_DELETED, aggregateId: ZONE_ID, payload: { zoneId: ZONE_ID }, attempts: 0 },
        { id: "o-3", eventType: CAMERA_SYNC_EVENT.ZONE_DELETED, aggregateId: ZONE_ID, payload: { zoneId: ZONE_ID }, attempts: 4 },
      ];
      const repo: any = {
        findDueCameraSyncEvents: async (limit: number) => due.slice(0, limit),
        updateCameraSyncEvent: async (id: string, data: any) => {
          updates.push({ id, ...data });
        },
      };
      const sent: string[] = [];
      const cameraClient: any = {
        notifySiteDeleted: async (p: any) => {
          sent.push(`site:${p.siteId}`);
          return { notified: true, affectedCount: 1 };
        },
        notifyZoneDeleted: async (p: any) => {
          sent.push(`zone:${p.zoneId}`);
          return { notified: false, affectedCount: 0 };
        },
      };
      const relay = new CameraSyncOutboxRelay(repo, cameraClient, {
        batchSize: 10,
        maxAttempts: 5,
        baseDelayMs: 1000,
      });
      const now = new Date("2026-12-04T10:00:00.000Z");

      const res = await relay.relayPending(now);

      assert.deepEqual(res, { delivered: 1, retried: 1, failed: 1 });
      assert.deepEqual(sent, [`site:${SITE_ID}`, `zone:${ZONE_ID}`, `zone:${ZONE_ID}`]);
      assert.equal(updates[0].status, CAMERA_SYNC_STATUS.DELIVERED);
      assert.equal(updates[1].status, CAMERA_SYNC_STATUS.PENDING);
      assert.equal(updates[1].attempts, 1);
      assert.equal(updates[1].nextAttemptAt.getTime(), now.getTime() + 1000);
      assert.equal(updates[2].status, CAMERA_SYNC_STATUS.FAILED);
      assert.equal(updates[2].attempts, 5);
    });
  });

  describe("Note 4: ReportingServiceClient falls back to internal M2M lookup on 403 custom role", () => {
    it("retries via /internal/versions/:id when user token returns 403 and INTERNAL_SERVICE_TOKEN is set", async () => {
      const originalFetch = global.fetch;
      const originalToken = envConfig.internalService.token;
      const calls: Array<{ url: string; headers: Record<string, string> }> = [];

      (envConfig.internalService as any).token = "m2m-internal-secret-32-chars-ok!";
      global.fetch = (async (url: any, init?: any) => {
        const u = String(url);
        const h = (init?.headers ?? {}) as Record<string, string>;
        calls.push({ url: u, headers: h });
        if (u.includes("/internal/versions/")) {
          return new Response(
            JSON.stringify({ data: { id: MODEL_ID, modelId: "m1", modelName: "YOLO11" } }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        return new Response(JSON.stringify({ error: "Forbidden" }), {
          status: 403,
          headers: { "Content-Type": "application/json" },
        });
      }) as typeof fetch;

      try {
        const client = new ReportingServiceClient("http://reporting-service:8894");
        const model = await client.findActiveModelVersion(MODEL_ID, "custom-role-jwt");

        assert.ok(model);
        assert.equal(model.id, MODEL_ID);
        assert.equal(calls.length, 2);
        assert.equal(calls[0].url, `http://reporting-service:8894/api/v1/ai-models/versions/${MODEL_ID}`);
        assert.equal(calls[0].headers["Authorization"], "Bearer custom-role-jwt");
        assert.equal(calls[1].url, `http://reporting-service:8894/api/v1/ai-models/internal/versions/${MODEL_ID}`);
        assert.equal(calls[1].headers[GATEWAY_HEADERS.INTERNAL_SERVICE_TOKEN], "m2m-internal-secret-32-chars-ok!");
        assert.equal(calls[1].headers["Authorization"], undefined);
      } finally {
        global.fetch = originalFetch;
        (envConfig.internalService as any).token = originalToken;
      }
    });
  });
});
