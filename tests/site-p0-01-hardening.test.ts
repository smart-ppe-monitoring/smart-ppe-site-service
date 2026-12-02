import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import jwt from "jsonwebtoken";
import { Request, Response } from "express";
import { authMiddleware, setApiKeyResolver } from "../src/middlewares/auth.middleware";
import { jwtConfig } from "../src/config/jwt.config";
import { JWT_PURPOSE } from "../src/common/constants/jwt.constant";
import { SafetyRuleService } from "../src/modules/safety-rule/safety-rule.service";
import { SafetyRuleCacheService } from "../src/modules/safety-rule/safety-rule-cache.service";
import { ROLES } from "../src/common/constants/role.constant";
import { ERROR_CODE } from "../src/common/errors/error-code";
import { AppError } from "../src/common/errors/app-error";

describe("SITE-P0-01 Security Hardening", () => {
  describe("SafetyRuleService cross-site BOLA protection (assertSiteAccess)", () => {
    const siteA = "11111111-1111-7000-8000-111111111111";
    const siteB = "22222222-2222-7000-8000-222222222222";
    const camB = "33333333-3333-7000-8000-333333333333";

    const managerSiteA = {
      id: "mgr-site-a",
      role: ROLES.SAFETY_MANAGER,
      siteId: siteA,
      siteIds: [siteA],
    };

    const adminUser = {
      id: "admin-1",
      role: ROLES.ADMIN,
      siteId: null,
      siteIds: [],
    };

    it("blocks non-Admin outside siteIds from reading/updating site safety config", async () => {
      const mockRepo: any = {
        findSiteById: async (id: string) => ({ id, name: "Site", code: "S1" }),
        findSiteSafetyConfig: async (siteId: string) => ({
          id: "cfg-1",
          siteId,
          confidenceThreshold: 0.7,
          helmetConfirmationDuration: 2,
          vestConfirmationDuration: 2,
          cooldownDuration: 30,
          enableNoHelmet: true,
          enableNoVest: true,
          enableRestrictedArea: false,
          modelVersionId: null,
          updatedBy: null,
          createdAt: new Date(),
          updatedAt: new Date(),
        }),
      };
      const service = new SafetyRuleService(
        mockRepo,
        {} as any,
        {} as any,
        new SafetyRuleCacheService(),
      );

      await assert.rejects(
        () => service.getSiteSafetyConfig(siteB, managerSiteA),
        (err: any) => err instanceof AppError && err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
      );

      await assert.rejects(
        () => service.updateSiteSafetyConfig(siteB, { confidenceThreshold: 0.8 }, managerSiteA.id, undefined, managerSiteA),
        (err: any) => err instanceof AppError && err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
      );

      const allowedSiteA = await service.getSiteSafetyConfig(siteA, managerSiteA);
      assert.equal(allowedSiteA.siteId, siteA);

      const allowedAdmin = await service.getSiteSafetyConfig(siteB, adminUser);
      assert.equal(allowedAdmin.siteId, siteB);
    });

    it("blocks non-Admin from reading/updating/deleting camera safety config of another site", async () => {
      const mockCamClient: any = {
        findCameraById: async (cameraId: string) => ({
          id: cameraId,
          siteId: siteB,
          name: "Cam B",
          code: "CAM-B",
        }),
      };
      const service = new SafetyRuleService(
        {} as any,
        mockCamClient,
        {} as any,
        new SafetyRuleCacheService(),
      );

      await assert.rejects(
        () => service.getCameraSafetyConfig(camB, undefined, managerSiteA),
        (err: any) => err instanceof AppError && err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
      );
      await assert.rejects(
        () => service.updateCameraSafetyConfig(camB, { confidenceThreshold: 0.9 }, managerSiteA.id, undefined, undefined, managerSiteA),
        (err: any) => err instanceof AppError && err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
      );
      await assert.rejects(
        () => service.deleteCameraSafetyConfig(camB, managerSiteA.id, undefined, undefined, managerSiteA),
        (err: any) => err instanceof AppError && err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
      );
    });

    it("blocks non-Admin on getEffectiveConfig (both cold lookup and warm cache hit) and invalidateCache for another site", async () => {
      const cache = new SafetyRuleCacheService();
      cache.set(`effective:site:${siteB}:camera:${camB}`, {
        siteId: siteB,
        siteName: "Site B",
        siteCode: "SB",
        cameraId: camB,
        cameraName: "Cam B",
        cameraCode: "CB",
        confidenceThreshold: 0.65,
        helmetConfirmationDuration: 2,
        confirmationDuration: 2,
        vestConfirmationDuration: 2,
        cooldownDuration: 30,
        rules: { enableNoHelmet: true, enableNoVest: true, enableRestrictedArea: false },
        modelVersion: null,
        restrictedAreas: [],
        source: "SITE_LEVEL",
        resolvedAt: new Date().toISOString(),
        captureFps: null,
        roiPolygon: null,
        motionSensitivity: null,
      });

      const mockCamClient: any = {
        findCameraById: async () => ({ id: camB, siteId: siteB, name: "Cam B", code: "CB" }),
      };

      const service = new SafetyRuleService({} as any, mockCamClient, {} as any, cache);

      // Even with a warm cache entry for camB, caller from siteA must get 403
      await assert.rejects(
        () => service.getEffectiveConfig({ cameraId: camB }, undefined, managerSiteA),
        (err: any) => err instanceof AppError && err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
      );

      await assert.rejects(
        () => service.invalidateCache(siteB, undefined, managerSiteA),
        (err: any) => err instanceof AppError && err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
      );

      await assert.rejects(
        () => service.invalidateCache(undefined, camB, managerSiteA),
        (err: any) => err instanceof AppError && err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
      );

      // ADMIN can still access effective config and invalidate cache across sites
      const adminRes = await service.getEffectiveConfig({ cameraId: camB }, undefined, adminUser);
      assert.equal(adminRes.siteId, siteB);
      await service.invalidateCache(undefined, camB, adminUser);
    });
  });

  describe("authMiddleware fail-closed purpose and mustChangePassword validation", () => {
    let originalPublicKey: string;
    let privateKey: string;

    beforeEach(() => {
      originalPublicKey = jwtConfig.publicKey;
      const pair = crypto.generateKeyPairSync("rsa", {
        modulusLength: 2048,
        publicKeyEncoding: { type: "spki", format: "pem" },
        privateKeyEncoding: { type: "pkcs8", format: "pem" },
      });
      privateKey = pair.privateKey;
      jwtConfig.publicKey = pair.publicKey;
      setApiKeyResolver(null);
    });

    afterEach(() => {
      jwtConfig.publicKey = originalPublicKey;
      setApiKeyResolver(null);
    });

    it("rejects Bearer JWT missing purpose claim (fail-closed) with 401", async () => {
      const token = jwt.sign(
        { sub: "u-1", email: "u1@example.com", role: ROLES.SAFETY_OFFICER },
        privateKey,
        { algorithm: "RS256", expiresIn: "1h" },
      );

      const req = { headers: { authorization: `Bearer ${token}` }, query: {}, cookies: {} } as unknown as Request;
      let err: any;
      await authMiddleware(req, {} as Response, (e) => { err = e; });

      assert.ok(err instanceof AppError);
      assert.equal(err.statusCode, 401);
      assert.equal(err.code, ERROR_CODE.UNAUTHORIZED);
    });

    it("rejects Bearer JWT with type='TEMP' with 401", async () => {
      const token = jwt.sign(
        { sub: "u-1", email: "u1@example.com", role: ROLES.SAFETY_OFFICER, purpose: JWT_PURPOSE.ACCESS, type: "TEMP" },
        privateKey,
        { algorithm: "RS256", expiresIn: "1h" },
      );

      const req = { headers: { authorization: `Bearer ${token}` }, query: {}, cookies: {} } as unknown as Request;
      let err: any;
      await authMiddleware(req, {} as Response, (e) => { err = e; });

      assert.ok(err instanceof AppError);
      assert.equal(err.statusCode, 401);
    });

    it("rejects RS256 JWT in x-api-key header when purpose is 2FA_VERIFICATION or missing (401) and when mustChangePassword=true (403)", async () => {
      const tempApiJwt = jwt.sign(
        { sub: "m2m-1", role: ROLES.ADMIN, purpose: "2FA_VERIFICATION" },
        privateKey,
        { algorithm: "RS256", expiresIn: "1h" },
      );
      const req1 = { headers: { "x-api-key": tempApiJwt }, query: {}, cookies: {} } as unknown as Request;
      let err1: any;
      await authMiddleware(req1, {} as Response, (e) => { err1 = e; });
      assert.ok(err1 instanceof AppError);
      assert.equal(err1.statusCode, 401);

      const noPurposeApiJwt = jwt.sign(
        { sub: "m2m-1", role: ROLES.ADMIN },
        privateKey,
        { algorithm: "RS256", expiresIn: "1h" },
      );
      const req2 = { headers: { "x-api-key": noPurposeApiJwt }, query: {}, cookies: {} } as unknown as Request;
      let err2: any;
      await authMiddleware(req2, {} as Response, (e) => { err2 = e; });
      assert.ok(err2 instanceof AppError);
      assert.equal(err2.statusCode, 401);

      const mustChangeJwt = jwt.sign(
        { sub: "m2m-1", role: ROLES.ADMIN, purpose: JWT_PURPOSE.ACCESS, mustChangePassword: true },
        privateKey,
        { algorithm: "RS256", expiresIn: "1h" },
      );
      const req3 = { headers: { "x-api-key": mustChangeJwt }, query: {}, cookies: {} } as unknown as Request;
      let err3: any;
      await authMiddleware(req3, {} as Response, (e) => { err3 = e; });
      assert.ok(err3 instanceof AppError);
      assert.equal(err3.statusCode, 403);
      assert.equal(err3.code, ERROR_CODE.FORBIDDEN);
    });
  });
});
