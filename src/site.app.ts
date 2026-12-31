import express from "express";
import cors from "cors";
import helmet from "helmet";
import cookieParser from "cookie-parser";
import {
  errorMiddleware,
  notFoundMiddleware,
} from "./middlewares/error.middleware";
import {
  siteRouter,
  siteInternalRouter,
  zoneRouter,
  restrictedAreaRouter,
} from "./modules/site/site.route";
import {
  safetyRuleRouter,
  safetyRuleInternalRouter,
} from "./modules/safety-rule/safety-rule.route";
import {
  rateLimitMiddleware,
  internalRateLimitMiddleware,
  isSharedRateLimitRedisConnected,
} from "./middlewares/rate-limit.middleware";
import {
  requestIdMiddleware,
  requireGatewayOrigin,
} from "./middlewares/request-id.middleware";
import { envConfig } from "./config/env.config";
import { serviceLogger, serviceMetrics } from "./common/observability";
import { sitePrisma } from "./database/site.client";
import { buildOpenApiSpec } from "./config/openapi/openapi.registry";
import { registerSiteOpenApi } from "./modules/site/site.openapi";
import { registerSafetyRuleOpenApi } from "./modules/safety-rule/safety-rule.openapi";

// Khởi tạo các định nghĩa OpenAPI
registerSiteOpenApi();
registerSafetyRuleOpenApi();

/**
 * Express Application cho Site Management Microservice (:8891)
 *
 * Đảm nhiệm:
 * - REST API cho Site domain (/api/v1/sites/*)
 * - REST API cho Zone domain (/api/v1/zones/*)
 * - REST API cho Restricted Areas (/api/v1/restricted-areas/*)
 * - Quản lý cấu hình an toàn & ngưỡng AI (/api/v1/sites/:id/safety-config)
 * - Health check cho Traefik Reverse Proxy load balancer
 */
const siteApp = express();

siteApp.set("trust proxy", envConfig.trustProxy);

// 1. Distributed Tracing & Security Headers
siteApp.use(requestIdMiddleware);
siteApp.use(serviceMetrics.middleware);
siteApp.get("/metrics", serviceMetrics.metricsHandler);
siteApp.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'none'"],
        scriptSrc: ["'none'"],
        styleSrc: ["'none'"],
        imgSrc: ["'none'"],
        frameAncestors: ["'none'"],
      },
    },
  }),
);

// 2. CORS Handling
const corsOptions: cors.CorsOptions = {
  origin: (origin, callback) => {
    const allowed = envConfig.cors.allowedOrigins.map((o) =>
      o.replace(/\/+$/, ""),
    );
    if (!origin) {
      callback(null, true);
      return;
    }
    const cleanOrigin = origin.replace(/\/+$/, "");
    if (allowed.includes("*")) {
      if (envConfig.nodeEnv !== "production") {
        callback(null, true);
        return;
      }
      console.error(
        "[CORS] CORS_ALLOWED_ORIGINS=* is not permitted in production.",
      );
      callback(null, false);
      return;
    }
    if (allowed.includes(cleanOrigin)) {
      callback(null, true);
    } else {
      callback(null, false);
    }
  },
  credentials: true,
};
siteApp.use(cors(corsOptions));
siteApp.use((req, res, next) => {
  const startNs = process.hrtime.bigint();
  res.on("finish", () => {
    const durationMs = Number(process.hrtime.bigint() - startNs) / 1e6;
    serviceLogger.httpAccess({
      method: req.method,
      url: req.originalUrl || req.url || "/",
      statusCode: res.statusCode,
      durationMs,
      contentLength: res.getHeader("content-length") as string | number | undefined,
      ip: req.ip,
      userAgent: req.headers["user-agent"],
    });
  });
  next();
});
siteApp.use(express.json({ limit: "100kb" }));
siteApp.use(express.urlencoded({ extended: false, limit: "50kb" }));
siteApp.use(cookieParser());

// 3. Health check endpoints cho Traefik Gateway & Monitoring
// SEC-37: Cache database health check result for 5 seconds to prevent DB connection pool starvation
let lastDbCheckTime = 0;
let cachedDbHealthy = false;
export const DB_HEALTH_CACHE_TTL_MS = 5000;

export async function checkDatabaseHealth(
  force = false,
  queryFn: () => Promise<any> = () => sitePrisma.$queryRaw`SELECT 1`,
): Promise<boolean> {
  const now = Date.now();
  if (!force && now - lastDbCheckTime < DB_HEALTH_CACHE_TTL_MS) {
    return cachedDbHealthy;
  }
  try {
    await queryFn();
    cachedDbHealthy = true;
  } catch {
    cachedDbHealthy = false;
  }
  lastDbCheckTime = now;
  return cachedDbHealthy;
}

let lastOutboxCheckTime = 0;
let cachedOutboxPending: number | null = null;

async function getPendingOutboxCount(): Promise<number | null> {
  const now = Date.now();
  if (now - lastOutboxCheckTime < DB_HEALTH_CACHE_TTL_MS) {
    return cachedOutboxPending;
  }
  try {
    const client: any = sitePrisma;
    if (typeof client.cameraSyncOutbox?.count === "function") {
      cachedOutboxPending = await client.cameraSyncOutbox.count({
        where: { status: "PENDING" },
      });
    } else {
      cachedOutboxPending = null;
    }
  } catch {
    cachedOutboxPending = null;
  }
  lastOutboxCheckTime = now;
  return cachedOutboxPending;
}

export function resetDatabaseHealthCache(): void {
  lastDbCheckTime = 0;
  cachedDbHealthy = false;
  lastOutboxCheckTime = 0;
  cachedOutboxPending = null;
}

const healthHandler = async (_req: express.Request, res: express.Response) => {
  const [isHealthy, outboxPending] = await Promise.all([
    checkDatabaseHealth(),
    getPendingOutboxCount(),
  ]);
  const dbStatus = isHealthy ? "up" : "down";
  const redisStatus = !envConfig.redis.enabled
    ? "disabled"
    : isSharedRateLimitRedisConnected()
      ? "up"
      : "down";

  res.status(isHealthy ? 200 : 503).json({
    status: isHealthy ? "ok" : "degraded",
    service: "site-service",
    checks: {
      database: dbStatus,
      redis: redisStatus,
      ...(envConfig.nodeEnv !== "production" && outboxPending !== null
        ? { cameraSyncOutboxPending: outboxPending }
        : {}),
    },
    timestamp: new Date().toISOString(),
    uptime: process.uptime(),
  });
};

siteApp.get("/health", healthHandler);
siteApp.get("/health/live", (_req, res) => res.status(200).json({ status: "ok" }));
siteApp.get("/api/v1/sites/health", healthHandler);
siteApp.get("/sites/health", healthHandler);

// 3.1 OpenAPI Specification Endpoint (Chỉ mở trên dev/staging, ẩn trên production)
if (envConfig.nodeEnv !== "production") {
  siteApp.get("/openapi.json", (_req, res) => res.status(200).json(buildOpenApiSpec()));
  siteApp.get("/api/v1/sites/openapi.json", (_req, res) => res.status(200).json(buildOpenApiSpec()));
}

// 4. Mount Site, Zone & Restricted Area Routes
// Internal M2M endpoint (mounted before siteRouter, outside requireGatewayOrigin)
siteApp.use(
  "/api/v1/sites/internal",
  internalRateLimitMiddleware,
  siteInternalRouter,
);
siteApp.use(
  "/sites/internal",
  internalRateLimitMiddleware,
  siteInternalRouter,
);

// Hỗ trợ dual-mount cả prefix /api/v1/sites và /sites khi qua Gateway hoặc gọi trực tiếp
siteApp.use(
  "/api/v1/sites",
  requireGatewayOrigin,
  rateLimitMiddleware,
  siteRouter,
);
siteApp.use(
  "/sites",
  requireGatewayOrigin,
  rateLimitMiddleware,
  siteRouter,
);

siteApp.use(
  "/api/v1/zones",
  requireGatewayOrigin,
  rateLimitMiddleware,
  zoneRouter,
);
siteApp.use(
  "/zones",
  requireGatewayOrigin,
  rateLimitMiddleware,
  zoneRouter,
);

siteApp.use(
  "/api/v1/restricted-areas",
  requireGatewayOrigin,
  rateLimitMiddleware,
  restrictedAreaRouter,
);
siteApp.use(
  "/restricted-areas",
  requireGatewayOrigin,
  rateLimitMiddleware,
  restrictedAreaRouter,
);

siteApp.use(
  "/api/v1/safety-rules/internal",
  internalRateLimitMiddleware,
  safetyRuleInternalRouter,
);
siteApp.use(
  "/safety-rules/internal",
  internalRateLimitMiddleware,
  safetyRuleInternalRouter,
);

siteApp.use(
  "/api/v1/safety-rules",
  requireGatewayOrigin,
  rateLimitMiddleware,
  safetyRuleRouter,
);
siteApp.use(
  "/safety-rules",
  requireGatewayOrigin,
  rateLimitMiddleware,
  safetyRuleRouter,
);

// 5. Error & 404 Handlers
siteApp.use(notFoundMiddleware);
siteApp.use(errorMiddleware);

export default siteApp;
