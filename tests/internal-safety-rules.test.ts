import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createRequireInternalServiceToken } from "../src/middlewares/internal-auth.middleware";
import { GATEWAY_HEADERS } from "../src/common/constants/gateway.constant";
import { ERROR_CODE } from "../src/common/errors/error-code";
import {
  safetyRuleRouter,
  safetyRuleInternalRouter,
} from "../src/modules/safety-rule/safety-rule.route";
import { CameraServiceClient } from "../src/clients/camera.client";
import { ReportingServiceClient } from "../src/clients/reporting.client";
import { envConfig } from "../src/config/env.config";

describe("Internal M2M Safety Rules & Service Clients", () => {
  it("createRequireInternalServiceToken enforces 503/401/403 and accepts valid token", () => {
    const emptyMw = createRequireInternalServiceToken(() => "");
    let capturedErr: any = null;
    emptyMw({ headers: {} } as any, {} as any, (err?: any) => {
      capturedErr = err;
    });
    assert.equal(capturedErr?.statusCode, 503);
    assert.equal(capturedErr?.code, ERROR_CODE.SERVICE_UNAVAILABLE);

    const mw = createRequireInternalServiceToken("m2m-site-secret-token-32-characters");
    capturedErr = null;
    mw({ headers: {} } as any, {} as any, (err?: any) => {
      capturedErr = err;
    });
    assert.equal(capturedErr?.statusCode, 401);

    capturedErr = null;
    mw(
      { headers: { [GATEWAY_HEADERS.INTERNAL_SERVICE_TOKEN]: "bad-token" } } as any,
      {} as any,
      (err?: any) => {
        capturedErr = err;
      },
    );
    assert.equal(capturedErr?.statusCode, 403);

    capturedErr = undefined;
    mw(
      {
        headers: {
          [GATEWAY_HEADERS.INTERNAL_SERVICE_TOKEN]: "m2m-site-secret-token-32-characters",
        },
      } as any,
      {} as any,
      (err?: any) => {
        capturedErr = err;
      },
    );
    assert.equal(capturedErr, undefined);
  });

  it("mounts /effective and /system-default on safetyRuleInternalRouter without authMiddleware", () => {
    const internalStack = (safetyRuleInternalRouter as any).stack as any[];
    const internalRouteLayers = internalStack.filter((layer) => layer.route?.path);

    const internalEffective = internalRouteLayers.find(
      (layer) => layer.route.path === "/effective",
    );
    const internalDefault = internalRouteLayers.find(
      (layer) => layer.route.path === "/system-default",
    );
    assert.ok(internalEffective, "/effective must exist on safetyRuleInternalRouter");
    assert.ok(internalDefault, "/system-default must exist on safetyRuleInternalRouter");

    const effectiveMiddlewares = internalEffective.route.stack.map((s: any) => s.name);
    assert.ok(effectiveMiddlewares.includes("requireInternalServiceTokenMiddleware"));
    assert.ok(!effectiveMiddlewares.includes("authMiddleware"));

    const defaultMiddlewares = internalDefault.route.stack.map((s: any) => s.name);
    assert.ok(defaultMiddlewares.includes("requireInternalServiceTokenMiddleware"));
    assert.ok(!defaultMiddlewares.includes("authMiddleware"));

    const publicStack = (safetyRuleRouter as any).stack as any[];
    const shadowedInternal = publicStack.filter(
      (layer) => layer.route?.path?.startsWith("/internal/"),
    );
    assert.equal(shadowedInternal.length, 0);
  });

  it("CameraServiceClient and ReportingServiceClient call M2M internal endpoints when User JWT is absent", async () => {
    const originalToken = envConfig.internalService.token;
    const originalFetch = globalThis.fetch;
    (envConfig.internalService as any).token = "m2m-token-for-clients-32-chars!!";

    const calls: Array<{ url: string; headers: Record<string, string> }> = [];
    globalThis.fetch = (async (url: any, init?: any) => {
      calls.push({ url: String(url), headers: init?.headers || {} });
      return new Response(
        JSON.stringify({
          success: true,
          data: {
            id: "cam-1",
            siteId: "site-1",
            code: "CAM-01",
            config: { captureFps: 15, roiPolygon: null, motionSensitivity: 50 },
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }) as typeof fetch;

    try {
      const camClient = new CameraServiceClient("http://camera-service:8892");
      const cam = await camClient.findCameraById("cam-1");
      const camCfg = await camClient.findCameraConfig("cam-1");
      assert.equal(cam?.code, "CAM-01");
      assert.equal(camCfg?.captureFps, 15);

      const repClient = new ReportingServiceClient("http://reporting-service:8894");
      await repClient.findActiveModelVersion(null);
      await repClient.findActiveModelVersion("ver-123");

      assert.equal(calls.length, 4);
      assert.equal(
        calls[0].url,
        "http://camera-service:8892/api/v1/cameras/internal/lookup?id=cam-1",
      );
      assert.equal(
        calls[1].url,
        "http://camera-service:8892/api/v1/cameras/internal/lookup?id=cam-1",
      );
      assert.equal(
        calls[2].url,
        "http://reporting-service:8894/api/v1/ai-models/internal/active-version",
      );
      assert.equal(
        calls[3].url,
        "http://reporting-service:8894/api/v1/ai-models/internal/versions/ver-123",
      );
      assert.ok(
        calls.every(
          (c) =>
            c.headers[GATEWAY_HEADERS.INTERNAL_SERVICE_TOKEN] ===
              "m2m-token-for-clients-32-chars!!" &&
            !c.headers["Authorization"],
        ),
      );
    } finally {
      globalThis.fetch = originalFetch;
      (envConfig.internalService as any).token = originalToken;
    }
  });
});
