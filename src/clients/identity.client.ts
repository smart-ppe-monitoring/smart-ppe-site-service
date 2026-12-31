import { envConfig } from "../config/env.config";
import { GATEWAY_HEADERS } from "../common/constants/gateway.constant";
import { buildTraceHeaders } from "../common/helpers/trace-context.helper";

/**
 * IdentityServiceClient — Inter-Service HTTP Client kết nối tới Identity Microservice (:9999)
 *
 * Dùng để đồng bộ best-effort khi công trường bị xóa vĩnh viễn (gỡ siteId khỏi users.site_ids).
 */
export class IdentityServiceClient {
  private readonly baseUrl: string;
  private readonly timeoutMs: number;

  constructor(baseUrl?: string, timeoutMs = 4000) {
    this.baseUrl = (baseUrl || envConfig.identity.serviceUrl).replace(/\/+$/, "");
    this.timeoutMs = timeoutMs;
  }

  /**
   * Thông báo Identity Service gỡ bỏ siteId khỏi mọi tài khoản người dùng sau khi xóa vĩnh viễn công trường.
   */
  async notifySiteDeleted(
    siteId: string,
    requestId?: string,
  ): Promise<{ notified: boolean; updatedCount: number }> {
    const url = `${this.baseUrl}/api/v1/users/internal/sites/${encodeURIComponent(siteId)}/unassign`;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.timeoutMs);

    const headers: Record<string, string> = buildTraceHeaders(
      {
        "Content-Type": "application/json",
        [GATEWAY_HEADERS.REQUEST_ID]: requestId || `req-site-${Date.now()}`,
      },
      requestId,
    );
    if (envConfig.internalService.token) {
      headers[GATEWAY_HEADERS.INTERNAL_SERVICE_TOKEN] =
        envConfig.internalService.token;
    }
    if (envConfig.gateway.internalSecret) {
      headers[GATEWAY_HEADERS.INTERNAL_SECRET] = envConfig.gateway.internalSecret;
    }

    try {
      const res = await fetch(url, {
        method: "POST",
        signal: controller.signal,
        headers,
      });

      if (!res.ok) {
        console.warn(
          `[IdentityClient] Internal site-unassign ${url} failed with status ${res.status}`,
        );
        return { notified: false, updatedCount: 0 };
      }

      const body = (await res.json()) as {
        data?: { updatedCount?: number };
        updatedCount?: number;
      };
      return {
        notified: true,
        updatedCount: Number(body?.data?.updatedCount ?? body?.updatedCount ?? 0),
      };
    } catch (err: unknown) {
      console.warn(
        `[IdentityClient] Failed to notify Identity Service at ${url}:`,
        (err as Error)?.message || err,
      );
      return { notified: false, updatedCount: 0 };
    } finally {
      clearTimeout(timeout);
    }
  }
}

export const identityServiceClient = new IdentityServiceClient();
