import { envConfig } from "../config/env.config";
import { GATEWAY_HEADERS } from "../common/constants/gateway.constant";
import { buildTraceHeaders } from "../common/helpers/trace-context.helper";
import { DEFAULT_MODEL_CAPABILITIES } from "../common/constants/rule-catalog.constant";
import { ResolvedAiModelVersionDto } from "../modules/safety-rule/safety-rule.dto";

/**
 * ReportingServiceClient — Inter-Service HTTP Client kết nối tới Reporting Microservice (:8894)
 *
 * Tuân thủ Clean Architecture & Database-per-Service:
 * - Không import Prisma Client của Reporting Service
 * - Lấy Base URL động từ envConfig.reporting.serviceUrl
 * - Cung cấp timeout, logging và graceful fallback an toàn
 */
export class ReportingServiceClient {
  private readonly baseUrl: string;
  private readonly timeoutMs: number;

  constructor(baseUrl?: string, timeoutMs = 5000) {
    this.baseUrl = (baseUrl || envConfig.reporting.serviceUrl).replace(/\/+$/, "");
    this.timeoutMs = timeoutMs;
  }

  private async requestWithStatus<T>(
    endpoint: string,
    options: RequestInit & { token?: string } = {},
  ): Promise<{ data: T | null; status: number }> {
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
      Object.assign(headers, buildTraceHeaders());
      if (!headers["x-request-id"]) {
        headers["x-request-id"] = `req-site-${Date.now()}`;
      }
    }

    try {
      const res = await fetch(url, {
        ...options,
        signal: controller.signal,
        headers,
      });

      if (!res.ok) {
        if (res.status !== 404) {
          console.warn(
            `[ReportingClient] Request to ${url} failed with status ${res.status}`,
          );
        }
        return { data: null, status: res.status };
      }

      const body = (await res.json()) as any;
      return { data: (body?.data ?? body) as T, status: res.status };
    } catch (err: unknown) {
      const errorMsg = (err as Error)?.message || String(err);
      console.warn(
        `[ReportingClient] Failed to communicate with Reporting Service (${url}):`,
        errorMsg,
      );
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
   * Tra cứu phiên bản AI Model đã triển khai (Active Deployed Version) hoặc theo modelVersionId cụ thể
   */
  async findActiveModelVersion(
    modelVersionId?: string | null,
    token?: string,
  ): Promise<ResolvedAiModelVersionDto | null> {
    const encodedVersionId = modelVersionId
      ? encodeURIComponent(modelVersionId)
      : null;
    const internalEndpoint = encodedVersionId
      ? `/api/v1/ai-models/internal/versions/${encodedVersionId}`
      : `/api/v1/ai-models/internal/active-version`;

    let result: ResolvedAiModelVersionDto | null = null;
    if (token) {
      const userEndpoint = encodedVersionId
        ? `/api/v1/ai-models/versions/${encodedVersionId}`
        : `/api/v1/ai-models/active-version`;
      const primary = await this.requestWithStatus<ResolvedAiModelVersionDto>(
        userEndpoint,
        { token },
      );
      result = primary.data;

      // Custom role có PPE_SAFETY_CONFIG_MANAGE/READ nhưng thiếu PPE_MODEL_READ bên reporting-service
      if (!result && primary.status === 403 && envConfig.internalService.token) {
        const fallback =
          await this.requestWithStatus<ResolvedAiModelVersionDto>(
            internalEndpoint,
          );
        result = fallback.data;
      }
    } else {
      result = await this.request<ResolvedAiModelVersionDto>(internalEndpoint);
    }

    if (result) {
      return {
        ...result,
        capabilities: result.capabilities ?? DEFAULT_MODEL_CAPABILITIES,
      };
    }

    // Nếu tìm kiếm theo modelVersionId cụ thể mà không thấy -> trả về null để báo lỗi không tồn tại
    if (modelVersionId) {
      return null;
    }

    // Graceful Fallback CHỈ dành cho trường hợp lấy Active Deployed Version mặc định khi Reporting Service tạm thời offline
    return {
      id: "0192e210-0000-7000-8000-000000000001",
      modelId: "model-1",
      modelName: "PPE YOLO11 Detector",
      modelCode: "YOLO_PPE",
      version: "1.0.0",
      framework: "PyTorch",
      inputSize: "640x640",
      status: "DEPLOYED",
      metrics: { mAP50: 0.9307 },
      capabilities: DEFAULT_MODEL_CAPABILITIES,
    };
  }
}

export const reportingServiceClient = new ReportingServiceClient();
