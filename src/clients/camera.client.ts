import { envConfig } from "../config/env.config";
import { GATEWAY_HEADERS } from "../common/constants/gateway.constant";
import { UpdateCameraSafetyConfigDto } from "../modules/safety-rule/safety-rule.dto";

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
  cooldownDuration?: number | null;
  enableNoHelmet?: boolean | null;
  enableNoVest?: boolean | null;
  enableRestrictedArea?: boolean | null;
  modelVersionId?: string | null;
  captureFps?: number;
  roiPolygon?: any;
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

  private async request<T>(
    endpoint: string,
    options: RequestInit & { token?: string } = {},
  ): Promise<T | null> {
    const url = `${this.baseUrl}${endpoint.startsWith("/") ? "" : "/"}${endpoint}`;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.timeoutMs);

    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      ...((options.headers as Record<string, string>) || {}),
    };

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
        if (res.status === 404) return null;
        console.warn(`[CameraClient] Request to ${url} failed with status ${res.status}`);
        return null;
      }

      const body = (await res.json()) as any;
      return (body?.data ?? body) as T;
    } catch (err: unknown) {
      const errorMsg = (err as Error)?.message || String(err);
      console.warn(`[CameraClient] Failed to communicate with Camera Service (${url}):`, errorMsg);
      return null;
    } finally {
      clearTimeout(timeout);
    }
  }

  /**
   * Tra cứu thông tin Camera theo ID (dùng internal lookup M2M khi không có User JWT)
   */
  async findCameraById(
    cameraId: string,
    token?: string,
  ): Promise<RemoteCameraItem | null> {
    if (!token) {
      return this.request<RemoteCameraItem>(
        `/api/v1/cameras/internal/lookup?id=${encodeURIComponent(cameraId)}`,
      );
    }
    return this.request<RemoteCameraItem>(`/api/v1/cameras/${cameraId}`, {
      token,
    });
  }

  /**
   * Tra cứu cấu hình an toàn riêng biệt của Camera (dùng internal lookup M2M khi không có User JWT)
   */
  async findCameraConfig(
    cameraId: string,
    token?: string,
  ): Promise<RemoteCameraConfig | null> {
    if (!token) {
      const lookup = await this.request<any>(
        `/api/v1/cameras/internal/lookup?id=${encodeURIComponent(cameraId)}`,
      );
      if (!lookup?.config) {
        return null;
      }
      return {
        id: lookup.id || cameraId,
        cameraId: lookup.id || cameraId,
        captureFps: lookup.config.captureFps,
        roiPolygon: lookup.config.roiPolygon ?? null,
        motionSensitivity: lookup.config.motionSensitivity,
      };
    }
    return this.request<RemoteCameraConfig>(
      `/api/v1/cameras/${cameraId}/config`,
      { token },
    );
  }

  /**
   * Cập nhật / tạo mới cấu hình an toàn cho Camera
   */
  async upsertCameraSafetyConfig(
    cameraId: string,
    data: UpdateCameraSafetyConfigDto,
    token?: string,
  ): Promise<RemoteCameraConfig | null> {
    const helmetConfirm =
      data.helmetConfirmationDuration !== undefined
        ? data.helmetConfirmationDuration
        : data.confirmationDuration;

    // SEC-04: Transmit all caller DTO fields in outbound body to Camera Service instead of omitting them
    const res = await this.request<any>(`/api/v1/cameras/${cameraId}/config`, {
      method: "PUT",
      body: JSON.stringify({
        processingEnabled: true,
        confidenceThreshold: data.confidenceThreshold,
        helmetConfirmationDuration: helmetConfirm,
        confirmationDuration: helmetConfirm,
        vestConfirmationDuration: data.vestConfirmationDuration,
        cooldownDuration: data.cooldownDuration,
        enableNoHelmet: data.enableNoHelmet,
        enableNoVest: data.enableNoVest,
        enableRestrictedArea: data.enableRestrictedArea,
        modelVersionId: data.modelVersionId,
      }),
      token,
    });
    if (!res) return null;

    const resolvedHelmet =
      res.helmetConfirmationDuration !== undefined
        ? res.helmetConfirmationDuration
        : res.confirmationDuration !== undefined
          ? res.confirmationDuration
          : helmetConfirm !== undefined
            ? helmetConfirm
            : null;

    return {
      id: res.id || `cfg-${cameraId}`,
      cameraId: res.cameraId || cameraId,
      confidenceThreshold:
        res.confidenceThreshold !== undefined
          ? res.confidenceThreshold
          : data.confidenceThreshold !== undefined
            ? data.confidenceThreshold
            : null,
      helmetConfirmationDuration: resolvedHelmet,
      confirmationDuration: resolvedHelmet,
      vestConfirmationDuration:
        res.vestConfirmationDuration !== undefined
          ? res.vestConfirmationDuration
          : data.vestConfirmationDuration !== undefined
            ? data.vestConfirmationDuration
            : null,
      cooldownDuration:
        res.cooldownDuration !== undefined
          ? res.cooldownDuration
          : data.cooldownDuration !== undefined
            ? data.cooldownDuration
            : null,
      enableNoHelmet:
        res.enableNoHelmet !== undefined
          ? res.enableNoHelmet
          : data.enableNoHelmet !== undefined
            ? data.enableNoHelmet
            : null,
      enableNoVest:
        res.enableNoVest !== undefined
          ? res.enableNoVest
          : data.enableNoVest !== undefined
            ? data.enableNoVest
            : null,
      enableRestrictedArea:
        res.enableRestrictedArea !== undefined
          ? res.enableRestrictedArea
          : data.enableRestrictedArea !== undefined
            ? data.enableRestrictedArea
            : null,
      modelVersionId:
        res.modelVersionId !== undefined
          ? res.modelVersionId
          : data.modelVersionId !== undefined
            ? data.modelVersionId
            : null,
      createdAt: res.createdAt || new Date().toISOString(),
      updatedAt: res.updatedAt || new Date().toISOString(),
    };
  }

  /**
   * Xóa ghi đè cấu hình Camera (trả về thừa kế từ Site)
   */
  async clearCameraSafetyConfig(
    cameraId: string,
    token?: string,
  ): Promise<boolean> {
    const result = await this.request<unknown>(
      `/api/v1/cameras/${cameraId}/config`,
      {
        method: "DELETE",
        token,
      },
    );
    return result !== null;
  }

  private async postInternalEventWithRetry(
    endpoint: string,
    payload: Record<string, unknown>,
  ): Promise<{ notified: boolean; affectedCount: number }> {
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
  }): Promise<{ notified: boolean; affectedCount: number }> {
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
