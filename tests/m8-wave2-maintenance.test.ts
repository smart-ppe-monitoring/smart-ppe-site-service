import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { maintenanceGuard } from "../src/middlewares/maintenance.middleware";
import { ERROR_CODE } from "../src/common/errors/error-code";

describe("M8 Wave 2 Satellite Maintenance Guard (READ_ONLY & Dynamic Bypass)", () => {
  it("allows GET/HEAD/OPTIONS and blocks POST/PUT/DELETE for non-bypassed users in READ_ONLY mode", async () => {
    const payload = JSON.stringify({
      enabled: true,
      status: "READ_ONLY",
      bypassRoles: ["ADMIN", "SAFETY_MANAGER"],
      bypassPermissions: ["MAINTENANCE_BYPASS"],
      bypassIps: ["10.50.0.0/16"],
    });
    const guard = maintenanceGuard({
      redisClient: { get: async () => payload },
    });

    for (const method of ["GET", "HEAD", "OPTIONS"]) {
      const req: any = {
        method,
        originalUrl: "/api/v1/sites",
        ip: "203.0.113.20",
        user: { role: "SAFETY_OFFICER", permissions: ["PPE_SITE_READ"] },
      };
      let errCaught: any;
      let nextCalled = false;
      await guard(req, {} as any, (err?: any) => {
        nextCalled = true;
        errCaught = err;
      });
      assert.equal(nextCalled, true, `${method} must call next`);
      assert.equal(errCaught, undefined, `${method} must pass in READ_ONLY`);
    }

    for (const method of ["POST", "PATCH", "DELETE"]) {
      const req: any = {
        method,
        originalUrl: "/api/v1/sites",
        ip: "203.0.113.20",
        user: { role: "SAFETY_OFFICER", permissions: ["PPE_SITE_READ"] },
      };
      let errCaught: any;
      await guard(req, {} as any, (err?: any) => {
        errCaught = err;
      });
      assert.equal(errCaught?.statusCode, 503, `${method} must be blocked in READ_ONLY`);
      assert.equal(errCaught?.code, ERROR_CODE.SYSTEM_MAINTENANCE);
    }
  });

  it("allows dynamic bypassRoles and bypassIps during READ_ONLY writes and full MAINTENANCE", async () => {
    const payload = JSON.stringify({
      enabled: true,
      status: "MAINTENANCE",
      bypassRoles: ["ADMIN", "SAFETY_MANAGER"],
      bypassPermissions: ["MAINTENANCE_BYPASS"],
      bypassIps: ["10.50.0.0/16"],
    });
    const guard = maintenanceGuard({
      redisClient: { get: async () => payload },
    });

    // Dynamic role bypass
    const managerReq: any = {
      method: "POST",
      originalUrl: "/api/v1/sites",
      ip: "203.0.113.20",
      user: { role: "SAFETY_MANAGER", permissions: [] },
    };
    let managerErr: any;
    let managerNext = false;
    await guard(managerReq, {} as any, (err?: any) => {
      managerNext = true;
      managerErr = err;
    });
    assert.equal(managerNext, true);
    assert.equal(managerErr, undefined);

    // Dynamic CIDR IP bypass (IPv4-mapped IPv6)
    const ipReq: any = {
      method: "POST",
      originalUrl: "/api/v1/sites",
      ip: "::ffff:10.50.99.12",
      user: { role: "SAFETY_OFFICER", permissions: [] },
    };
    let ipErr: any;
    let ipNext = false;
    await guard(ipReq, {} as any, (err?: any) => {
      ipNext = true;
      ipErr = err;
    });
    assert.equal(ipNext, true);
    assert.equal(ipErr, undefined);
  });
});

