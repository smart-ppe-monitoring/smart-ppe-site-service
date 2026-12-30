import "dotenv/config";
import dns from "node:dns";

// Force IPv4-first resolution in Node.js runtime to prevent ENETUNREACH on platforms without IPv6 routing
try {
  dns.setDefaultResultOrder("ipv4first");
} catch {
  // Graceful fallback if not supported in runtime
}

import IORedis from "ioredis";
import siteApp from "./site.app";
import { envConfig } from "./config/env.config";
import { sitePrisma } from "./database/site.client";
import { safetyRuleCacheService } from "./modules/safety-rule/safety-rule-cache.service";
import {
  closeSharedRateLimitRedisClient,
  getSharedRateLimitRedisClient,
} from "./middlewares/rate-limit.middleware";
import { siteRepository } from "./modules/site/site.repository";
import { CameraSyncOutboxRelay } from "./modules/site/camera-sync.outbox";
import { ruleCatalogRepository } from "./modules/safety-rule/rule-catalog.repository";

const PORT = envConfig.site.port;
const cameraSyncRelay = new CameraSyncOutboxRelay(siteRepository);

const isTestEnv =
  process.env.NODE_ENV === "test" ||
  Boolean(process.env.NODE_TEST_CONTEXT) ||
  process.env.npm_lifecycle_event === "test";

if (envConfig.redis.enabled && !isTestEnv) {
  const pubSubSubscriber = new IORedis({
    host: envConfig.redis.host,
    port: envConfig.redis.port,
    password: envConfig.redis.password,
    lazyConnect: true,
    maxRetriesPerRequest: null,
    retryStrategy: (times) => Math.min(times * 200, 5000),
  });
  pubSubSubscriber.on("error", () => {});
  pubSubSubscriber.connect().catch(() => {});
  getSharedRateLimitRedisClient();
  safetyRuleCacheService.initPubSub(
    pubSubSubscriber,
    () => getSharedRateLimitRedisClient(),
  );
}

/**
 * Site Microservice Process (:8891)
 *
 * Chịu trách nhiệm độc quyền:
 * 1. Phục vụ HTTP API cho Site, Zone, Safety Config và Restricted Areas
 * 2. Tương tác trực tiếp với cơ sở dữ liệu ppe_site_db
 * 3. Hoạt động sau Traefik reverse proxy hoặc Standalone
 */
export const server = isTestEnv
  ? null
  : siteApp.listen(PORT, () => {
      console.log(
        `[Site Service] Running on http://localhost:${PORT} in ${envConfig.nodeEnv} mode`,
      );
      console.log(
        `[Site Service] ✅ Listening for sites, zones and restricted areas on port ${PORT}`,
      );
      cameraSyncRelay.start();
      void ruleCatalogRepository
        .ensureDefaultCatalogSeeded()
        .then((count) => {
          console.log(
            `[Site Service] ✅ Verified ${count} default safety_rule_catalog entries.`,
          );
        })
        .catch((err: any) => {
          console.warn(
            "[Site Service] Failed to seed default safety_rule_catalog on startup:",
            err?.message || err,
          );
        });
    });

let isShuttingDown = false;

export async function handleSiteShutdown(
  signal: string,
  exitCode: number = 0,
): Promise<void> {
  if (isShuttingDown) return;
  isShuttingDown = true;

  console.log(
    `\n[Site Service] Received ${signal}. Starting graceful shutdown...`,
  );

  const forceExitTimer = setTimeout(() => {
    console.error(
      "[Site Service] Graceful shutdown timed out (10s). Forcing termination.",
    );
    process.exit(1);
  }, 10000);
  forceExitTimer.unref();

  try {
    // 1. Close idle HTTP connections
    if (server && typeof server.closeIdleConnections === "function") {
      server.closeIdleConnections();
    }

    // 2. Stop accepting new HTTP requests
    if (server) {
      await new Promise<void>((resolve) => {
        server.close((err) => {
          if (err) {
            console.error("[Site Service] Error closing HTTP server:", err);
          } else {
            console.log("[Site Service] Closed HTTP server successfully.");
          }
          resolve();
        });
      });
    }

    // 3. Disconnect Redis Pub/Sub & database client
    await cameraSyncRelay.stop().catch(() => {});
    await safetyRuleCacheService.closePubSub().catch(() => {});
    await closeSharedRateLimitRedisClient().catch(() => {});
    await sitePrisma.$disconnect().catch((err: any) => {
      console.warn("[Site Service] Error disconnecting sitePrisma:", err.message);
    });
    console.log("[Site Service] Disconnected from site database.");

    clearTimeout(forceExitTimer);
    console.log("[Site Service] Graceful shutdown completed.");
    if (!isTestEnv) {
      process.exit(exitCode);
    }
  } catch (error) {
    console.error("[Site Service] Error during graceful shutdown:", error);
    clearTimeout(forceExitTimer);
    if (!isTestEnv) {
      process.exit(1);
    }
  }
}

process.on("SIGTERM", () => void handleSiteShutdown("SIGTERM", 0));
process.on("SIGINT", () => void handleSiteShutdown("SIGINT", 0));

process.on("unhandledRejection", (reason) => {
  console.error("[Site Service] Unhandled Promise Rejection:", reason);
  void handleSiteShutdown("unhandledRejection", 1);
});

process.on("uncaughtException", (error) => {
  console.error("[Site Service] Uncaught Exception:", error);
  void handleSiteShutdown("uncaughtException", 1);
});
