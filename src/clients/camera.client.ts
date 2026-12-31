import { envConfig } from "../config/env.config";
import { GATEWAY_HEADERS } from "../common/constants/gateway.constant";
import { buildTraceHeaders } from "../common/helpers/trace-context.helper";

export interface RemoteCameraItem {
  id: string;
  siteId: string;
  zoneId?: string | null;
  name: string;
  code: string;
  status: string;
}

export interface RemoteCameraConfig {
  id: string;
  cameraId: string;
  confidenceThreshold?: number | null;
  helmetConfirmationDuration?: number | null;
  confirmationDuration?: number | null;
  vestConfirmationDuration?: number | null;
  restrictedAreaConfirmationDuration?: number | null;
  cooldownDuration?: number | null;
  enableNoHelmet?: boolean | null;
  enableNoVest?: boolean | null;
  enableRestrictedArea?: boolean | null;
  modelVersionId?: string | null;
  captureFps?: number;
  roiPolygon?: any;
  roiPolygons?: any;
  motionSensitivity?: number;
  createdAt?: string | Date;
  updatedAt?: string | Date;
}

/**
 * CameraServiceClient — Inter-Service HTTP Client kết nối tới Camera Microservice (:8892)
 *
 * Tuân thủ Clean Architecture & Database-per-Service:
 * - Không import Prisma Client của Camera Service
 * - Lấy Base URL động từ envConfig.camera.serviceUrl
 * - Cung cấp timeout, logging và graceful fallback an toàn
 */
export class CameraServiceClient {
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly retryDelaysMs: number[];

  constructor(
    baseUrl?: string,
    timeoutMs = 5000,
    options?: { retryDelaysMs?: number[] },
  ) {
    this.baseUrl = (baseUrl || envConfig.camera.serviceUrl).replace(/\/+$/, "");
    this.timeoutMs = timeoutMs;
    this.retryDelaysMs =
      options?.retryDelaysMs ??
      (envConfig.nodeEnv === "test" ? [0] : [0, 200, 600]);
  }

  private async requestWithStatus<T>(
    endpoint: string,
    options: RequestInit & { token?: string } = {},
  ): Promise<{ data: T | null; status: number }> {
    const url = `${this.baseUrl}${endpoint.startsWith("/") ? "" : "/"}${endpoint}`;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.timeoutMs);

    const headers: Record<string, string> = buildTraceHeaders({
      "Content-Type": "application/json",
      ...((options.headers as Record<string, string>) || {}),
    });

    if (options.token) {
      headers["Authorization"] = options.token.startsWith("Bearer ")
        ? options.token
        : `Bearer ${options.token}`;
    } else if (envConfig.internalService.token) {
      headers[GATEWAY_HEADERS.INTERNAL_SERVICE_TOKEN] =
        envConfig.internalService.token;
    }

    if (envConfig.gateway.internalSecret) {
      headers["x-gateway-secret"] = envConfig.gateway.internalSecret;
    }

    if (!headers["x-request-id"]) {
      headers["x-request-id"] = `req-site-${Date.now()}`;
    }

    try {
      const res = await fetch(url, {
        ...options,
        signal: controller.signal,
        headers,
      });

      if (!res.ok) {
        if (res.status !== 404) {
          console.warn(`[CameraClient] Request to ${url} failed with status ${res.status}`);
        }
        return { data: null, status: res.status };
      }

      const body = (await res.json()) as any;
      return { data: (body?.data ?? body) as T, status: res.status };
    } catch (err: unknown) {
      const errorMsg = (err as Error)?.message || String(err);
      console.warn(`[CameraClient] Failed to communicate with Camera Service (${url}):`, errorMsg);
      return { data: null, status: 0 };
    } finally {
      clearTimeout(timeout);
    }
  }

  private async request<T>(
    endpoint: string,
    options: RequestInit & { token?: string } = {},
  ): Promise<T | null> {
    const res = await this.requestWithStatus<T>(endpoint, options);
    return res.data;
  }

  /**
   * Tra cứu thông tin Camera theo ID (dùng internal lookup M2M khi không có User JWT hoặc bị 403 custom role)
   */
  async findCameraById(
    cameraId: string,
    token?: string,
  ): Promise<RemoteCameraItem | null> {
    const internalEndpoint = `/api/v1/cameras/internal/lookup?id=${encodeURIComponent(cameraId)}`;
    if (!token) {
      return this.request<RemoteCameraItem>(internalEndpoint);
    }
    const primary = await this.requestWithStatus<RemoteCameraItem>(
      `/api/v1/cameras/${cameraId}`,
      { token },
    );
    if (!primary.data && primary.status === 403 && envConfig.internalService.token) {
      return this.request<RemoteCameraItem>(internalEndpoint);
    }
    return primary.data;
  }

  /**
   * Tra cứu cấu hình an toàn/phần cứng của Camera (dùng internal lookup M2M khi không có User JWT hoặc bị 403 custom role)
   */
  async findCameraConfig(
    cameraId: string,
    token?: string,
  ): Promise<RemoteCameraConfig | null> {
    const internalEndpoint = `/api/v1/cameras/internal/lookup?id=${encodeURIComponent(cameraId)}`;
    if (!token) {
      const lookup = await this.request<any>(internalEndpoint);
      if (!lookup?.config) {
        return null;
      }
      return {
        id: lookup.id || cameraId,
        cameraId: lookup.id || cameraId,
        captureFps: lookup.config.captureFps,
        roiPolygon: lookup.config.roiPolygon ?? null,
        roiPolygons: lookup.config.roiPolygons ?? null,
        motionSensitivity: lookup.config.motionSensitivity,
      };
    }
    const primary = await this.requestWithStatus<RemoteCameraConfig>(
      `/api/v1/cameras/${cameraId}/config`,
      { token },
    );
    if (!primary.data && primary.status === 403 && envConfig.internalService.token) {
      const lookup = await this.request<any>(internalEndpoint);
      if (!lookup?.config) return null;
      return {
        id: lookup.id || cameraId,
        cameraId: lookup.id || cameraId,
        captureFps: lookup.config.captureFps,
        roiPolygon: lookup.config.roiPolygon ?? null,
        roiPolygons: lookup.config.roiPolygons ?? null,
        motionSensitivity: lookup.config.motionSensitivity,
      };
    }
    return primary.data;
  }

  /**
   * Tra cứu đồng thời thông tin Camera + CameraConfig chỉ trong 1 HTTP call M2M khi không có User JWT
   */
  async findCameraWithConfig(
    cameraId: string,
    token?: string,
  ): Promise<{ camera: RemoteCameraItem; config: RemoteCameraConfig | null } | null> {
    if (!token) {
      const lookup = await this.request<any>(
        `/api/v1/cameras/internal/lookup?id=${encodeURIComponent(cameraId)}`,
      );
      if (!lookup) return null;
      const cfg = lookup.config
        ? {
            id: lookup.id || cameraId,
            cameraId: lookup.id || cameraId,
            captureFps: lookup.config.captureFps,
            roiPolygon: lookup.config.roiPolygon ?? null,
            roiPolygons: lookup.config.roiPolygons ?? null,
            motionSensitivity: lookup.config.motionSensitivity,
          }
        : null;
      return { camera: lookup as RemoteCameraItem, config: cfg };
    }
    const camera = await this.findCameraById(cameraId, token);
    if (!camera) return null;
    const config = await this.findCameraConfig(cameraId, token);
    return { camera, config };
  }

  private async postInternalEventWithRetry(
    endpoint: string,
    payload: Record<string, unknown>,
  ): Promise<{ notified: boolean; affectedCount: number; affectedCameraIds?: string[] }> {
    const url = `${this.baseUrl}${endpoint.startsWith("/") ? "" : "/"}${endpoint}`;

    for (let attempt = 0; attempt < this.retryDelaysMs.length; attempt += 1) {
      const delayMs = this.retryDelaysMs[attempt] ?? 0;
      if (delayMs > 0) {
        await new Promise((resolve) => setTimeout(resolve, delayMs));
      }

      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), this.timeoutMs);
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
        "x-request-id": `req-site-${Date.now()}`,
      };
      if (envConfig.internalService.token) {
        headers[GATEWAY_HEADERS.INTERNAL_SERVICE_TOKEN] =
          envConfig.internalService.token;
      }
      if (envConfig.gateway.internalSecret) {
        headers["x-gateway-secret"] = envConfig.gateway.internalSecret;
      }

      try {
        const res = await fetch(url, {
          method: "POST",
          signal: controller.signal,
          headers,
          body: JSON.stringify(payload),
        });

        if (res.ok) {
          const body = (await res.json()) as any;
          return {
            notified: true,
            affectedCount: Number(body?.data?.affectedCount ?? 0),
            ...(Array.isArray(body?.data?.affectedCameraIds)
              ? { affectedCameraIds: body.data.affectedCameraIds }
              : {}),
          };
        }

        const isRetryable = res.status >= 500 || res.status === 429;
        console.warn(
          `[CameraClient] Internal event ${endpoint} failed with status ${res.status} (attempt ${attempt + 1}/${this.retryDelaysMs.length})`,
        );
        if (!isRetryable) {
          return { notified: false, affectedCount: 0 };
        }
      } catch (err: unknown) {
        const errorMsg = (err as Error)?.message || String(err);
        console.warn(
          `[CameraClient] Failed to dispatch ${endpoint} (attempt ${attempt + 1}/${this.retryDelaysMs.length}):`,
          errorMsg,
        );
      } finally {
        clearTimeout(timeout);
      }
    }

    return { notified: false, affectedCount: 0 };
  }

  /**
   * Đồng bộ xóa mềm camera khi công trường bị xóa cưỡng bức (M2M internal event + retry).
   */
  async notifySiteDeleted(payload: {
    siteId: string;
    deletedAt?: string;
    reason?: string;
  }): Promise<{ notified: boolean; affectedCount: number; affectedCameraIds?: string[] }> {
    return this.postInternalEventWithRetry(
      "/api/v1/cameras/internal/events/site-deleted",
      payload,
    );
  }

  /**
   * Đồng bộ gỡ zoneId khỏi camera khi phân khu bị xóa (M2M internal event + retry).
   */
  async notifyZoneDeleted(payload: {
    zoneId: string;
    siteId?: string;
    deletedAt?: string;
  }): Promise<{ notified: boolean; affectedCount: number }> {
    return this.postInternalEventWithRetry(
      "/api/v1/cameras/internal/events/zone-deleted",
      payload,
    );
  }
}

export const cameraServiceClient = new CameraServiceClient();
