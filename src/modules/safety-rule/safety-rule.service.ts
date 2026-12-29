import { AppError } from "../../common/errors/app-error";
import { ERROR_CODE } from "../../common/errors/error-code";
import {
  SafetyRuleRepository,
  safetyRuleRepository,
} from "./safety-rule.repository";
import {
  SafetyRuleCacheService,
  safetyRuleCacheService,
} from "./safety-rule-cache.service";
import {
  CameraServiceClient,
  cameraServiceClient,
  ReportingServiceClient,
  reportingServiceClient,
} from "../../clients";
import {
  UpdateSiteSafetyConfigDto,
  UpdateZoneSafetyConfigDto,
  UpdateCameraSafetyConfigDto,
  EffectiveSafetyConfigQueryDto,
  EffectiveSafetyConfigResultDto,
  SiteSafetyConfigItemDto,
  ZoneSafetyConfigItemDto,
  CameraSafetyConfigItemDto,
} from "./safety-rule.dto";
import {
  RuleCatalogService,
  ruleCatalogService,
} from "./rule-catalog.service";
import {
  normalizeStoredRuleConfigs,
  resolveEffectiveRuleConfigs,
} from "./rule-config.helper";
import {
  DEFAULT_SAFETY_CONFIG,
  CONFIG_RESOLUTION_SOURCE,
  ConfigResolutionSource,
} from "./safety-rule.constant";
import { RULE_CONFIG_SOURCE } from "../../common/constants/rule-catalog.constant";
import { AUDIT_ACTION } from "../../common/constants/audit-log.constant";
import { PERMISSIONS } from "../../common/constants/permission.constant";
import { ROLES } from "../../common/constants/role.constant";
import { assertSiteActive } from "../site/site-status.guard";

export interface SafetyRuleActorContext {
  id?: string;
  role?: string;
  siteId?: string | null;
  siteIds?: string[];
  permissions?: string[];
}

/**
 * SafetyRuleService — Tầng nghiệp vụ điều phối quy tắc an toàn PPE
 *
 * Tuân thủ Clean Architecture:
 * - Điều phối dữ liệu CSDL Site nội bộ qua SafetyRuleRepository.
 * - Điều phối dữ liệu ngoại vi qua CameraServiceClient và ReportingServiceClient.
 * - Quản lý phân tầng thừa kế cấu hình: Camera Override -> Site Config -> System Default.
 * - Quản lý bộ đệm phân cấp SafetyRuleCacheService.
 */
export class SafetyRuleService {
  private readonly repository: SafetyRuleRepository;
  private readonly cameraClient: CameraServiceClient;
  private readonly reportingClient: ReportingServiceClient;
  private readonly cache: SafetyRuleCacheService;
  private readonly catalogService: RuleCatalogService;

  constructor(
    repository?: SafetyRuleRepository,
    cameraClient?: CameraServiceClient,
    reportingClient?: ReportingServiceClient,
    cache?: SafetyRuleCacheService,
    catalogService?: RuleCatalogService,
  ) {
    this.repository = repository || safetyRuleRepository;
    this.cameraClient = cameraClient || cameraServiceClient;
    this.reportingClient = reportingClient || reportingServiceClient;
    this.cache = cache || safetyRuleCacheService;
    this.catalogService = catalogService || ruleCatalogService;
  }

  private canManageAiModel(user?: SafetyRuleActorContext): boolean {
    if (!user) return true;
    if (user.role === ROLES.ADMIN || user.role === "ADMIN") return true;
    return Boolean(user.permissions?.includes(PERMISSIONS.PPE_MODEL_MANAGE));
  }

  private assertSiteAccess(
    siteId: string,
    user?: SafetyRuleActorContext,
  ): void {
    if (!user || user.role === ROLES.ADMIN) {
      return;
    }

    const allowedSiteIds = new Set<string>();
    if (Array.isArray(user.siteIds)) {
      for (const sid of user.siteIds) {
        if (sid) allowedSiteIds.add(sid);
      }
    }
    if (user.siteId) {
      allowedSiteIds.add(user.siteId);
    }

    if (!allowedSiteIds.has(siteId)) {
      throw new AppError(
        "Bạn không có quyền truy cập cấu hình an toàn của công trường này",
        403,
        ERROR_CODE.FORBIDDEN,
      );
    }
  }

  private extractHelmetDuration(
    record:
      | {
          helmetConfirmationDuration?: unknown;
          confirmationDuration?: unknown;
        }
      | null
      | undefined,
  ): number | null {
    if (!record) return null;
    if (record.helmetConfirmationDuration !== undefined) {
      return record.helmetConfirmationDuration !== null
        ? Number(record.helmetConfirmationDuration)
        : null;
    }
    if (
      record.confirmationDuration !== undefined &&
      record.confirmationDuration !== null
    ) {
      return Number(record.confirmationDuration);
    }
    return null;
  }

  /**
   * Trích xuất thời gian xác nhận Vùng cấm.
   * - Trường có mặt (kể cả null) -> dùng giá trị đó (null = kế thừa tầng trên).
   * - Trường vắng mặt (bản ghi/payload/legacy remote cũ) -> fallback theo thời gian xác nhận Mũ
   *   của chính bản ghi đó (giữ hành vi cũ khi vùng cấm dùng chung thời gian với Mũ).
   */
  private extractRestrictedAreaDuration(
    record:
      | {
          restrictedAreaConfirmationDuration?: unknown;
        }
      | null
      | undefined,
    helmetFallback: number | null,
  ): number | null {
    if (!record) return null;
    if (record.restrictedAreaConfirmationDuration !== undefined) {
      return record.restrictedAreaConfirmationDuration !== null
        ? Number(record.restrictedAreaConfirmationDuration)
        : null;
    }
    return helmetFallback;
  }

  // ── 1. System Default ──────────────────────────────────────────────────────
  getSystemDefault() {
    return {
      confidenceThreshold: DEFAULT_SAFETY_CONFIG.confidenceThreshold,
      helmetConfirmationDuration:
        DEFAULT_SAFETY_CONFIG.helmetConfirmationDuration,
      confirmationDuration: DEFAULT_SAFETY_CONFIG.helmetConfirmationDuration,
      vestConfirmationDuration: DEFAULT_SAFETY_CONFIG.vestConfirmationDuration,
      restrictedAreaConfirmationDuration:
        DEFAULT_SAFETY_CONFIG.restrictedAreaConfirmationDuration,
      cooldownDuration: DEFAULT_SAFETY_CONFIG.cooldownDuration,
      rules: {
        enableNoHelmet: DEFAULT_SAFETY_CONFIG.enableNoHelmet,
        enableNoVest: DEFAULT_SAFETY_CONFIG.enableNoVest,
        enableRestrictedArea: DEFAULT_SAFETY_CONFIG.enableRestrictedArea,
      },
      modelVersionId: DEFAULT_SAFETY_CONFIG.modelVersionId,
      source: CONFIG_RESOLUTION_SOURCE.SYSTEM_DEFAULT,
    };
  }

  // ── 2. Site Safety Config ──────────────────────────────────────────────────
  async getSiteSafetyConfig(
    siteId: string,
    user?: SafetyRuleActorContext,
  ): Promise<SiteSafetyConfigItemDto> {
    this.assertSiteAccess(siteId, user);
    const site = await this.repository.findSiteById(siteId);
    if (!site) {
      throw new AppError(
        "Không tìm thấy công trường",
        404,
        ERROR_CODE.NOT_FOUND,
      );
    }

    let config = await this.repository.findSiteSafetyConfig(siteId);
    if (!config) {
      config = await this.repository.upsertSiteSafetyConfig(siteId, {
        confidenceThreshold: DEFAULT_SAFETY_CONFIG.confidenceThreshold,
        helmetConfirmationDuration:
          DEFAULT_SAFETY_CONFIG.helmetConfirmationDuration,
        vestConfirmationDuration:
          DEFAULT_SAFETY_CONFIG.vestConfirmationDuration,
        restrictedAreaConfirmationDuration:
          DEFAULT_SAFETY_CONFIG.restrictedAreaConfirmationDuration,
        cooldownDuration: DEFAULT_SAFETY_CONFIG.cooldownDuration,
        enableNoHelmet: DEFAULT_SAFETY_CONFIG.enableNoHelmet,
        enableNoVest: DEFAULT_SAFETY_CONFIG.enableNoVest,
        enableRestrictedArea: DEFAULT_SAFETY_CONFIG.enableRestrictedArea,
      });
    }

    const helmetDuration =
      this.extractHelmetDuration(config as any) ??
      DEFAULT_SAFETY_CONFIG.helmetConfirmationDuration;

    return {
      id: config.id,
      siteId: config.siteId,
      confidenceThreshold: Number(config.confidenceThreshold),
      helmetConfirmationDuration: helmetDuration,
      confirmationDuration: helmetDuration,
      vestConfirmationDuration:
        config.vestConfirmationDuration !== null &&
        config.vestConfirmationDuration !== undefined
          ? Number(config.vestConfirmationDuration)
          : DEFAULT_SAFETY_CONFIG.vestConfirmationDuration,
      restrictedAreaConfirmationDuration:
        this.extractRestrictedAreaDuration(config as any, helmetDuration) ??
        helmetDuration,
      cooldownDuration: config.cooldownDuration,
      enableNoHelmet: config.enableNoHelmet,
      enableNoVest: config.enableNoVest,
      enableRestrictedArea: config.enableRestrictedArea,
      ruleConfigs: normalizeStoredRuleConfigs((config as any).ruleConfigs),
      configVersion: Number((config as any).configVersion ?? 1),
      modelVersionId: config.modelVersionId,
      updatedBy: config.updatedBy,
      createdAt: config.createdAt.toISOString(),
      updatedAt: config.updatedAt.toISOString(),
    };
  }

  async updateSiteSafetyConfig(
    siteId: string,
    data: UpdateSiteSafetyConfigDto,
    actorId?: string,
    meta?: { ipAddress?: string; userAgent?: string },
    user?: SafetyRuleActorContext,
    token?: string,
  ): Promise<SiteSafetyConfigItemDto> {
    this.assertSiteAccess(siteId, user);
    const site = await this.repository.findSiteById(siteId);
    if (!site) {
      throw new AppError(
        "Không tìm thấy công trường",
        404,
        ERROR_CODE.NOT_FOUND,
      );
    }
    assertSiteActive(site);

    if (data.modelVersionId !== undefined) {
      const existingConfig =
        typeof this.repository.findSiteSafetyConfig === "function"
          ? await this.repository.findSiteSafetyConfig(siteId)
          : null;
      const incomingModelId = data.modelVersionId ?? null;
      const currentModelId = existingConfig?.modelVersionId ?? null;
      if (incomingModelId !== currentModelId && !this.canManageAiModel(user)) {
        throw new AppError(
          "Chỉ Quản trị viên mới có quyền thay đổi phiên bản mô hình AI",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
    }

    if (data.modelVersionId) {
      const modelVersion = await this.reportingClient.findActiveModelVersion(
        data.modelVersionId,
        token,
      );
      if (!modelVersion) {
        throw new AppError(
          "Không tìm thấy phiên bản mô hình AI được chỉ định",
          404,
          ERROR_CODE.NOT_FOUND,
        );
      }
    }

    const updated = await this.repository.upsertSiteSafetyConfig(
      siteId,
      data,
      actorId,
    );

    // Xóa cache liên quan đến site này
    this.cache.invalidateSite(siteId);
    if (typeof (this.cache as any).publishRulesUpdated === "function") {
      (this.cache as any).publishRulesUpdated({
        siteId,
        configVersion: Number((updated as any).configVersion ?? 1),
      });
    }

    // Ghi nhận Audit Log
    await this.repository.recordAuditLog({
      actorId,
      action: AUDIT_ACTION.UPDATE_PPE_SAFETY_CONFIG,
      targetId: siteId,
      details: {
        siteName: site.name,
        siteCode: site.code,
        changes: data,
      },
      ipAddress: meta?.ipAddress,
      userAgent: meta?.userAgent,
    });

    const updatedHelmetDuration =
      this.extractHelmetDuration(updated as any) ??
      DEFAULT_SAFETY_CONFIG.helmetConfirmationDuration;

    return {
      id: updated.id,
      siteId: updated.siteId,
      confidenceThreshold: Number(updated.confidenceThreshold),
      helmetConfirmationDuration: updatedHelmetDuration,
      confirmationDuration: updatedHelmetDuration,
      vestConfirmationDuration:
        updated.vestConfirmationDuration !== null &&
        updated.vestConfirmationDuration !== undefined
          ? Number(updated.vestConfirmationDuration)
          : DEFAULT_SAFETY_CONFIG.vestConfirmationDuration,
      restrictedAreaConfirmationDuration:
        this.extractRestrictedAreaDuration(
          updated as any,
          updatedHelmetDuration,
        ) ?? updatedHelmetDuration,
      cooldownDuration: updated.cooldownDuration,
      enableNoHelmet: updated.enableNoHelmet,
      enableNoVest: updated.enableNoVest,
      enableRestrictedArea: updated.enableRestrictedArea,
      ruleConfigs: normalizeStoredRuleConfigs((updated as any).ruleConfigs),
      configVersion: Number((updated as any).configVersion ?? 1),
      modelVersionId: updated.modelVersionId,
      updatedBy: updated.updatedBy,
      createdAt: updated.createdAt.toISOString(),
      updatedAt: updated.updatedAt.toISOString(),
    };
  }

  // ── 2b. Zone Safety Config Overrides (3-Tier Policy) ──────────────────────
  async getZoneSafetyConfig(
    zoneId: string,
    user?: SafetyRuleActorContext,
  ): Promise<ZoneSafetyConfigItemDto> {
    const zone = await this.repository.findZoneById(zoneId);
    if (!zone) {
      throw new AppError("Không tìm thấy khu vực", 404, ERROR_CODE.NOT_FOUND);
    }
    this.assertSiteAccess(zone.siteId, user);

    const config = await this.repository.findZoneSafetyConfig(zoneId);
    if (!config) {
      const nowIso = new Date().toISOString();
      return {
        id: "",
        zoneId,
        siteId: zone.siteId,
        ruleConfigs: [],
        configVersion: 1,
        modelVersionId: null,
        updatedBy: null,
        createdAt: nowIso,
        updatedAt: nowIso,
      };
    }

    return {
      id: config.id,
      zoneId: config.zoneId,
      siteId: zone.siteId,
      ruleConfigs: normalizeStoredRuleConfigs(config.ruleConfigs),
      configVersion: Number(config.configVersion ?? 1),
      modelVersionId: config.modelVersionId ?? null,
      updatedBy: config.updatedBy ?? null,
      createdAt: (config.createdAt instanceof Date
        ? config.createdAt
        : new Date(config.createdAt || Date.now())
      ).toISOString(),
      updatedAt: (config.updatedAt instanceof Date
        ? config.updatedAt
        : new Date(config.updatedAt || Date.now())
      ).toISOString(),
    };
  }

  async updateZoneSafetyConfig(
    zoneId: string,
    data: UpdateZoneSafetyConfigDto,
    actorId?: string,
    meta?: { ipAddress?: string; userAgent?: string },
    user?: SafetyRuleActorContext,
    token?: string,
  ): Promise<ZoneSafetyConfigItemDto> {
    const zone = await this.repository.findZoneById(zoneId);
    if (!zone) {
      throw new AppError("Không tìm thấy khu vực", 404, ERROR_CODE.NOT_FOUND);
    }
    this.assertSiteAccess(zone.siteId, user);
    const site = await this.repository.findSiteById(zone.siteId);
    if (!site) {
      throw new AppError("Không tìm thấy công trường", 404, ERROR_CODE.NOT_FOUND);
    }
    assertSiteActive(site);

    if (data.modelVersionId !== undefined) {
      const existingZoneCfg = await this.repository.findZoneSafetyConfig(zoneId);
      const incomingModelId = data.modelVersionId ?? null;
      const currentModelId = existingZoneCfg?.modelVersionId ?? null;
      if (incomingModelId !== currentModelId && !this.canManageAiModel(user)) {
        throw new AppError(
          "Chỉ Quản trị viên mới có quyền thay đổi phiên bản mô hình AI",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
    }

    if (data.modelVersionId) {
      const modelVersion = await this.reportingClient.findActiveModelVersion(
        data.modelVersionId,
        token,
      );
      if (!modelVersion) {
        throw new AppError(
          "Không tìm thấy phiên bản mô hình AI được chỉ định",
          404,
          ERROR_CODE.NOT_FOUND,
        );
      }
    }

    const updated = await this.repository.upsertZoneSafetyConfig(
      zoneId,
      data,
      actorId,
    );

    this.cache.invalidateSite(zone.siteId);
    if (typeof (this.cache as any).publishRulesUpdated === "function") {
      (this.cache as any).publishRulesUpdated({
        siteId: zone.siteId,
        zoneId,
        configVersion: Number(updated?.configVersion ?? 1),
      });
    }

    await this.repository.recordAuditLog({
      actorId,
      action: AUDIT_ACTION.UPDATE_PPE_SAFETY_CONFIG,
      targetId: zoneId,
      details: {
        scope: "ZONE",
        siteId: zone.siteId,
        zoneName: zone.name,
        zoneCode: zone.code,
        changes: data,
      },
      ipAddress: meta?.ipAddress,
      userAgent: meta?.userAgent,
    });

    return {
      id: updated.id,
      zoneId: updated.zoneId,
      siteId: zone.siteId,
      ruleConfigs: normalizeStoredRuleConfigs(updated.ruleConfigs),
      configVersion: Number(updated.configVersion ?? 1),
      modelVersionId: updated.modelVersionId ?? null,
      updatedBy: updated.updatedBy ?? null,
      createdAt: (updated.createdAt instanceof Date
        ? updated.createdAt
        : new Date(updated.createdAt || Date.now())
      ).toISOString(),
      updatedAt: (updated.updatedAt instanceof Date
        ? updated.updatedAt
        : new Date(updated.updatedAt || Date.now())
      ).toISOString(),
    };
  }

  async deleteZoneSafetyConfig(
    zoneId: string,
    actorId?: string,
    meta?: { ipAddress?: string; userAgent?: string },
    user?: SafetyRuleActorContext,
  ): Promise<void> {
    const zone = await this.repository.findZoneById(zoneId);
    if (!zone) {
      throw new AppError("Không tìm thấy khu vực", 404, ERROR_CODE.NOT_FOUND);
    }
    this.assertSiteAccess(zone.siteId, user);
    const site = await this.repository.findSiteById(zone.siteId);
    if (!site) {
      throw new AppError("Không tìm thấy công trường", 404, ERROR_CODE.NOT_FOUND);
    }
    assertSiteActive(site);

    await this.repository.deleteZoneSafetyConfig(zoneId);
    this.cache.invalidateSite(zone.siteId);
    if (typeof (this.cache as any).publishRulesUpdated === "function") {
      (this.cache as any).publishRulesUpdated({
        siteId: zone.siteId,
        zoneId,
      });
    }

    await this.repository.recordAuditLog({
      actorId,
      action: AUDIT_ACTION.UPDATE_PPE_SAFETY_CONFIG,
      targetId: zoneId,
      details: {
        scope: "ZONE",
        siteId: zone.siteId,
        zoneName: zone.name,
        message: "Đã xóa cấu hình override của khu vực, quay về kế thừa từ Site",
      },
      ipAddress: meta?.ipAddress,
      userAgent: meta?.userAgent,
    });
  }

  // ── 3. Camera Safety Config Overrides ──────────────────────────────────────
  async getCameraSafetyConfig(
    cameraId: string,
    token?: string,
    user?: SafetyRuleActorContext,
  ): Promise<CameraSafetyConfigItemDto> {
    const camera = await this.cameraClient.findCameraById(cameraId, token);
    if (!camera) {
      throw new AppError("Không tìm thấy camera", 404, ERROR_CODE.NOT_FOUND);
    }
    this.assertSiteAccess(camera.siteId, user);

    // 1. Tìm trong DB nội bộ của Site Service (Cách 1)
    const config =
      typeof this.repository.findCameraSafetyConfig === "function"
        ? await this.repository.findCameraSafetyConfig(cameraId)
        : null;

    if (!config) {
      // Fallback sang cameraClient nếu có dữ liệu legacy
      const remote = await this.cameraClient.findCameraConfig(cameraId, token);
      if (
        remote &&
        (remote.confidenceThreshold !== undefined ||
          remote.helmetConfirmationDuration !== undefined ||
          remote.confirmationDuration !== undefined ||
          remote.vestConfirmationDuration !== undefined ||
          remote.restrictedAreaConfirmationDuration !== undefined ||
          remote.enableNoHelmet !== undefined)
      ) {
        const remoteHelmetDuration = this.extractHelmetDuration(remote);
        return {
          id: remote.id,
          cameraId: remote.cameraId,
          confidenceThreshold:
            remote.confidenceThreshold !== null && remote.confidenceThreshold !== undefined
              ? Number(remote.confidenceThreshold)
              : null,
          helmetConfirmationDuration: remoteHelmetDuration,
          confirmationDuration: remoteHelmetDuration,
          vestConfirmationDuration:
            remote.vestConfirmationDuration !== null &&
            remote.vestConfirmationDuration !== undefined
              ? Number(remote.vestConfirmationDuration)
              : null,
          // Legacy remote thiếu trường vùng cấm -> dùng thời gian xác nhận Mũ của chính remote
          restrictedAreaConfirmationDuration: this.extractRestrictedAreaDuration(
            remote,
            remoteHelmetDuration,
          ),
          cooldownDuration: remote.cooldownDuration ?? null,
          enableNoHelmet: remote.enableNoHelmet ?? null,
          enableNoVest: remote.enableNoVest ?? null,
          enableRestrictedArea: remote.enableRestrictedArea ?? null,
          modelVersionId: remote.modelVersionId ?? null,
          createdAt: (remote.createdAt instanceof Date ? remote.createdAt : new Date(remote.createdAt || Date.now())).toISOString(),
          updatedAt: (remote.updatedAt instanceof Date ? remote.updatedAt : new Date(remote.updatedAt || Date.now())).toISOString(),
        };
      }

      return {
        id: "",
        cameraId,
        confidenceThreshold: null,
        helmetConfirmationDuration: null,
        confirmationDuration: null,
        vestConfirmationDuration: null,
        restrictedAreaConfirmationDuration: null,
        cooldownDuration: null,
        enableNoHelmet: null,
        enableNoVest: null,
        enableRestrictedArea: null,
        modelVersionId: null,
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      };
    }

    const camHelmetDuration = this.extractHelmetDuration(config);
    return {
      id: config.id,
      cameraId: config.cameraId,
      confidenceThreshold:
        config.confidenceThreshold !== null && config.confidenceThreshold !== undefined
          ? Number(config.confidenceThreshold)
          : null,
      helmetConfirmationDuration: camHelmetDuration,
      confirmationDuration: camHelmetDuration,
      vestConfirmationDuration:
        config.vestConfirmationDuration !== null &&
        config.vestConfirmationDuration !== undefined
          ? Number(config.vestConfirmationDuration)
          : null,
      restrictedAreaConfirmationDuration: this.extractRestrictedAreaDuration(
        config,
        camHelmetDuration,
      ),
      cooldownDuration: config.cooldownDuration ?? null,
      enableNoHelmet: config.enableNoHelmet ?? null,
      enableNoVest: config.enableNoVest ?? null,
      enableRestrictedArea: config.enableRestrictedArea ?? null,
      ruleConfigs: normalizeStoredRuleConfigs((config as any).ruleConfigs),
      configVersion: Number((config as any).configVersion ?? 1),
      modelVersionId: config.modelVersionId ?? null,
      createdAt: config.createdAt.toISOString(),
      updatedAt: config.updatedAt.toISOString(),
    };
  }

  async updateCameraSafetyConfig(
    cameraId: string,
    data: UpdateCameraSafetyConfigDto,
    actorId?: string,
    meta?: { ipAddress?: string; userAgent?: string },
    token?: string,
    user?: SafetyRuleActorContext,
  ): Promise<CameraSafetyConfigItemDto> {
    const camera = await this.cameraClient.findCameraById(cameraId, token);
    if (!camera) {
      throw new AppError("Không tìm thấy camera", 404, ERROR_CODE.NOT_FOUND);
    }
    this.assertSiteAccess(camera.siteId, user);
    if (typeof this.repository.findSiteById === "function") {
      const site = await this.repository.findSiteById(camera.siteId);
      if (!site) {
        throw new AppError("Không tìm thấy công trường", 404, ERROR_CODE.NOT_FOUND);
      }
      assertSiteActive(site);
    }

    if (data.modelVersionId !== undefined) {
      const existingCamCfg =
        typeof this.repository.findCameraSafetyConfig === "function"
          ? await this.repository.findCameraSafetyConfig(cameraId)
          : null;
      const incomingModelId = data.modelVersionId ?? null;
      const currentModelId = existingCamCfg?.modelVersionId ?? null;
      if (incomingModelId !== currentModelId && !this.canManageAiModel(user)) {
        throw new AppError(
          "Chỉ Quản trị viên mới có quyền thay đổi phiên bản mô hình AI",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
    }

    if (data.modelVersionId) {
      const modelVersion = await this.reportingClient.findActiveModelVersion(
        data.modelVersionId,
        token,
      );
      if (!modelVersion) {
        throw new AppError(
          "Không tìm thấy phiên bản mô hình AI được chỉ định",
          404,
          ERROR_CODE.NOT_FOUND,
        );
      }
    }

    const updated = await this.repository.upsertCameraSafetyConfig(
      cameraId,
      data,
      actorId,
    );

    if (!updated) {
      throw new AppError(
        "Không thể cập nhật cấu hình an toàn cho camera",
        500,
        ERROR_CODE.INTERNAL_SERVER_ERROR,
      );
    }

    // Xóa cache cho camera này
    this.cache.invalidateCamera(cameraId);
    if (typeof (this.cache as any).publishRulesUpdated === "function") {
      (this.cache as any).publishRulesUpdated({
        siteId: camera.siteId,
        zoneId: camera.zoneId ?? undefined,
        cameraId,
        configVersion: Number((updated as any).configVersion ?? 1),
      });
    }

    // Ghi nhận Audit Log
    await this.repository.recordAuditLog({
      actorId,
      action: AUDIT_ACTION.UPDATE_PPE_CAMERA_SAFETY_CONFIG,
      targetId: cameraId,
      details: {
        cameraName: camera.name,
        cameraCode: camera.code,
        changes: data,
      },
      ipAddress: meta?.ipAddress,
      userAgent: meta?.userAgent,
    });

    const updatedCamHelmetDuration = this.extractHelmetDuration(updated);
    return {
      id: updated.id,
      cameraId: updated.cameraId,
      confidenceThreshold:
        updated.confidenceThreshold !== null && updated.confidenceThreshold !== undefined
          ? Number(updated.confidenceThreshold)
          : null,
      helmetConfirmationDuration: updatedCamHelmetDuration,
      confirmationDuration: updatedCamHelmetDuration,
      vestConfirmationDuration:
        updated.vestConfirmationDuration !== null &&
        updated.vestConfirmationDuration !== undefined
          ? Number(updated.vestConfirmationDuration)
          : null,
      restrictedAreaConfirmationDuration: this.extractRestrictedAreaDuration(
        updated,
        updatedCamHelmetDuration,
      ),
      cooldownDuration: updated.cooldownDuration ?? null,
      enableNoHelmet: updated.enableNoHelmet ?? null,
      enableNoVest: updated.enableNoVest ?? null,
      enableRestrictedArea: updated.enableRestrictedArea ?? null,
      ruleConfigs: normalizeStoredRuleConfigs((updated as any).ruleConfigs),
      configVersion: Number((updated as any).configVersion ?? 1),
      modelVersionId: updated.modelVersionId ?? null,
      createdAt: (updated.createdAt instanceof Date ? updated.createdAt : new Date(updated.createdAt || Date.now())).toISOString(),
      updatedAt: (updated.updatedAt instanceof Date ? updated.updatedAt : new Date(updated.updatedAt || Date.now())).toISOString(),
    };
  }

  async deleteCameraSafetyConfig(
    cameraId: string,
    actorId?: string,
    meta?: { ipAddress?: string; userAgent?: string },
    token?: string,
    user?: SafetyRuleActorContext,
  ): Promise<void> {
    const camera = await this.cameraClient.findCameraById(cameraId, token);
    if (!camera) {
      throw new AppError("Không tìm thấy camera", 404, ERROR_CODE.NOT_FOUND);
    }
    this.assertSiteAccess(camera.siteId, user);
    if (typeof this.repository.findSiteById === "function") {
      const site = await this.repository.findSiteById(camera.siteId);
      if (!site) {
        throw new AppError("Không tìm thấy công trường", 404, ERROR_CODE.NOT_FOUND);
      }
      assertSiteActive(site);
    }

    // Chỉ xóa override an toàn trong ppe_site_db. KHÔNG gọi DELETE /cameras/:id/config
    // vì CameraConfig bên camera-service chứa ROI/FPS/resolution, không chứa safety rule.
    if (typeof this.repository.deleteCameraSafetyConfig === "function") {
      await this.repository.deleteCameraSafetyConfig(cameraId);
    }
    this.cache.invalidateCamera(cameraId);
    if (typeof (this.cache as any).publishRulesUpdated === "function") {
      (this.cache as any).publishRulesUpdated({
        siteId: camera.siteId,
        zoneId: camera.zoneId ?? undefined,
        cameraId,
      });
    }

    await this.repository.recordAuditLog({
      actorId,
      action: AUDIT_ACTION.DELETE_PPE_CAMERA_SAFETY_CONFIG,
      targetId: cameraId,
      details: {
        cameraName: camera.name,
        cameraCode: camera.code,
        message: "Đã xóa toàn bộ cấu hình override và quay về kế thừa từ Site",
      },
      ipAddress: meta?.ipAddress,
      userAgent: meta?.userAgent,
    });
  }

  // ── 4. Effective Safety & AI Config Resolution (Trọng tâm BE-10) ───────────
  async getEffectiveConfig(
    query: EffectiveSafetyConfigQueryDto,
    token?: string,
    user?: SafetyRuleActorContext,
  ): Promise<EffectiveSafetyConfigResultDto> {
    if (query.siteId) {
      this.assertSiteAccess(query.siteId, user);
    }

    const cached = query.cameraId
      ? this.cache.getForCamera(query.cameraId)
      : query.zoneId
        ? this.cache.get(`effective:zone:${query.zoneId}`)
        : query.siteId
          ? this.cache.get(`effective:site:${query.siteId}`)
          : null;

    if (cached) {
      if (query.siteId && cached.siteId !== query.siteId) {
        throw new AppError(
          "Camera không thuộc công trường được chỉ định",
          400,
          ERROR_CODE.VALIDATION_ERROR,
        );
      }
      if (cached.siteId) {
        this.assertSiteAccess(cached.siteId, user);
      }
      return cached;
    }

    let siteId = query.siteId;
    let resolvedZoneId: string | null = query.zoneId ?? null;
    let camera: any = null;
    let cameraSafetyOverride: any = null;
    let cameraHardware: any = null;
    let isCameraOverride = false;

    if (query.cameraId) {
      if (
        !token &&
        typeof (this.cameraClient as any).findCameraWithConfig === "function"
      ) {
        const lookup = await (this.cameraClient as any).findCameraWithConfig(
          query.cameraId,
          token,
        );
        camera = lookup?.camera ?? null;
        if (!camera) {
          throw new AppError("Không tìm thấy camera", 404, ERROR_CODE.NOT_FOUND);
        }
        if (query.siteId && camera.siteId !== query.siteId) {
          throw new AppError(
            "Camera không thuộc công trường được chỉ định",
            400,
            ERROR_CODE.VALIDATION_ERROR,
          );
        }
        siteId = camera.siteId;
        if (siteId) {
          this.assertSiteAccess(siteId, user);
        }
        cameraSafetyOverride =
          typeof this.repository.findCameraSafetyConfig === "function"
            ? await this.repository.findCameraSafetyConfig(query.cameraId)
            : null;
        cameraHardware = lookup?.config ?? null;
      } else {
        camera = await this.cameraClient.findCameraById(query.cameraId, token);
        if (!camera) {
          throw new AppError("Không tìm thấy camera", 404, ERROR_CODE.NOT_FOUND);
        }
        if (query.siteId && camera.siteId !== query.siteId) {
          throw new AppError(
            "Camera không thuộc công trường được chỉ định",
            400,
            ERROR_CODE.VALIDATION_ERROR,
          );
        }
        siteId = camera.siteId;
        if (siteId) {
          this.assertSiteAccess(siteId, user);
        }

        const [localSafety, hardware] = await Promise.all([
          typeof this.repository.findCameraSafetyConfig === "function"
            ? this.repository.findCameraSafetyConfig(query.cameraId)
            : Promise.resolve(null),
          this.cameraClient.findCameraConfig(query.cameraId, token),
        ]);
        cameraSafetyOverride = localSafety;
        cameraHardware = hardware;
      }
    }

    if (!siteId && resolvedZoneId && typeof this.repository.findZoneById === "function") {
      const zone = await this.repository.findZoneById(resolvedZoneId);
      if (!zone) {
        throw new AppError("Không tìm thấy khu vực", 404, ERROR_CODE.NOT_FOUND);
      }
      siteId = zone.siteId;
    }

    if (!siteId) {
      throw new AppError(
        "Không xác định được công trường",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }
    this.assertSiteAccess(siteId, user);

    if (!resolvedZoneId && camera?.zoneId) {
      resolvedZoneId = camera.zoneId;
    }

    const site = await this.repository.findSiteById(siteId);
    if (!site) {
      throw new AppError(
        "Không tìm thấy công trường",
        404,
        ERROR_CODE.NOT_FOUND,
      );
    }

    const [siteConfig, zoneConfig, catalog] = await Promise.all([
      this.repository.findSiteSafetyConfig(siteId),
      resolvedZoneId && typeof this.repository.findZoneSafetyConfig === "function"
        ? this.repository.findZoneSafetyConfig(resolvedZoneId)
        : Promise.resolve(null),
      this.catalogService.listAllCached(),
    ]);
    const cameraConfig = cameraSafetyOverride || cameraHardware;

    const targetModelVersionId =
      cameraConfig?.modelVersionId ??
      zoneConfig?.modelVersionId ??
      siteConfig?.modelVersionId ??
      null;

    // Đồng thời resolve model version và restricted areas
    const [modelVersion, restrictedAreas] = await Promise.all([
      this.reportingClient.findActiveModelVersion(targetModelVersionId, token),
      this.repository.findRestrictedAreas(siteId, resolvedZoneId),
    ]);

    const effectiveRuleConfigs = resolveEffectiveRuleConfigs({
      catalog,
      siteRuleConfigs: normalizeStoredRuleConfigs((siteConfig as any)?.ruleConfigs),
      siteLegacy: siteConfig as any,
      zoneRuleConfigs: normalizeStoredRuleConfigs(zoneConfig?.ruleConfigs),
      cameraRuleConfigs: normalizeStoredRuleConfigs(
        (cameraConfig as any)?.ruleConfigs,
      ),
      cameraLegacy: cameraConfig,
      modelCapabilities: modelVersion?.capabilities ?? null,
    });

    const byCode = new Map(effectiveRuleConfigs.map((r) => [r.code, r]));
    const effHelmet = byCode.get("NO_HELMET");
    const effVest = byCode.get("NO_VEST");
    const effRestricted = byCode.get("RESTRICTED_AREA");

    const cameraHelmetDuration = this.extractHelmetDuration(cameraConfig);
    const siteHelmetDuration = this.extractHelmetDuration(siteConfig as any);
    const cameraRestrictedAreaDuration = this.extractRestrictedAreaDuration(
      cameraConfig,
      cameraHelmetDuration,
    );
    const siteRestrictedAreaDuration = this.extractRestrictedAreaDuration(
      siteConfig as any,
      siteHelmetDuration,
    );

    // Kiểm tra xem camera có trường override nào không
    if (
      (cameraConfig &&
        ((cameraConfig.confidenceThreshold !== null &&
          cameraConfig.confidenceThreshold !== undefined) ||
          cameraHelmetDuration !== null ||
          (cameraConfig.vestConfirmationDuration !== null &&
            cameraConfig.vestConfirmationDuration !== undefined) ||
          cameraRestrictedAreaDuration !== null ||
          (cameraConfig.cooldownDuration !== null &&
            cameraConfig.cooldownDuration !== undefined) ||
          (cameraConfig.enableNoHelmet !== null &&
            cameraConfig.enableNoHelmet !== undefined) ||
          (cameraConfig.enableNoVest !== null &&
            cameraConfig.enableNoVest !== undefined) ||
          (cameraConfig.enableRestrictedArea !== null &&
            cameraConfig.enableRestrictedArea !== undefined) ||
          (cameraConfig.modelVersionId !== null &&
            cameraConfig.modelVersionId !== undefined))) ||
      effectiveRuleConfigs.some(
        (r) => r.effectiveSource === RULE_CONFIG_SOURCE.CAMERA_OVERRIDE,
      )
    ) {
      isCameraOverride = true;
    }

    const isZoneOverride =
      !isCameraOverride &&
      (Boolean(zoneConfig?.modelVersionId) ||
        effectiveRuleConfigs.some(
          (r) => r.effectiveSource === RULE_CONFIG_SOURCE.ZONE_OVERRIDE,
        ));

    // Thứ bậc phân giải: Camera Override -> Zone Override -> Site Level -> System Default
    const confidenceThreshold =
      effHelmet?.minConfidence ??
      (cameraConfig?.confidenceThreshold !== null &&
      cameraConfig?.confidenceThreshold !== undefined
        ? Number(cameraConfig.confidenceThreshold)
        : siteConfig?.confidenceThreshold !== undefined &&
            siteConfig?.confidenceThreshold !== null
          ? Number(siteConfig.confidenceThreshold)
          : DEFAULT_SAFETY_CONFIG.confidenceThreshold);

    const helmetConfirmationDuration =
      effHelmet?.confirmationSeconds ??
      (cameraHelmetDuration !== null
        ? cameraHelmetDuration
        : siteHelmetDuration !== null
          ? siteHelmetDuration
          : DEFAULT_SAFETY_CONFIG.helmetConfirmationDuration);

    const vestConfirmationDuration =
      effVest?.confirmationSeconds ??
      (cameraConfig?.vestConfirmationDuration !== null &&
      cameraConfig?.vestConfirmationDuration !== undefined
        ? Number(cameraConfig.vestConfirmationDuration)
        : siteConfig?.vestConfirmationDuration !== null &&
            siteConfig?.vestConfirmationDuration !== undefined
          ? Number(siteConfig.vestConfirmationDuration)
          : DEFAULT_SAFETY_CONFIG.vestConfirmationDuration);

    const restrictedAreaConfirmationDuration =
      effRestricted?.confirmationSeconds ??
      cameraRestrictedAreaDuration ??
      siteRestrictedAreaDuration ??
      DEFAULT_SAFETY_CONFIG.restrictedAreaConfirmationDuration;

    const cooldownDuration =
      effHelmet?.cooldownSeconds ??
      (cameraConfig?.cooldownDuration !== null &&
      cameraConfig?.cooldownDuration !== undefined
        ? cameraConfig.cooldownDuration
        : (siteConfig?.cooldownDuration ??
          DEFAULT_SAFETY_CONFIG.cooldownDuration));

    const enableNoHelmet =
      effHelmet?.enabled ??
      (cameraConfig?.enableNoHelmet !== null &&
      cameraConfig?.enableNoHelmet !== undefined
        ? cameraConfig.enableNoHelmet
        : (siteConfig?.enableNoHelmet ?? DEFAULT_SAFETY_CONFIG.enableNoHelmet));

    const enableNoVest =
      effVest?.enabled ??
      (cameraConfig?.enableNoVest !== null &&
      cameraConfig?.enableNoVest !== undefined
        ? cameraConfig.enableNoVest
        : (siteConfig?.enableNoVest ?? DEFAULT_SAFETY_CONFIG.enableNoVest));

    const enableRestrictedArea =
      effRestricted?.enabled ??
      (cameraConfig?.enableRestrictedArea !== null &&
      cameraConfig?.enableRestrictedArea !== undefined
        ? cameraConfig.enableRestrictedArea
        : (siteConfig?.enableRestrictedArea ??
          DEFAULT_SAFETY_CONFIG.enableRestrictedArea));

    let source: ConfigResolutionSource = CONFIG_RESOLUTION_SOURCE.SYSTEM_DEFAULT;
    if (isCameraOverride) {
      source = CONFIG_RESOLUTION_SOURCE.CAMERA_OVERRIDE;
    } else if (isZoneOverride) {
      source = CONFIG_RESOLUTION_SOURCE.ZONE_OVERRIDE;
    } else if (siteConfig) {
      source = CONFIG_RESOLUTION_SOURCE.SITE_LEVEL;
    }

    const captureFps = cameraHardware?.captureFps ?? null;
    const roiPolygon = cameraHardware?.roiPolygon ?? null;
    const roiPolygons = cameraHardware?.roiPolygons ?? null;
    const motionSensitivity = cameraHardware?.motionSensitivity ?? null;

    const configVersion =
      Number((siteConfig as any)?.configVersion ?? 1) +
      Number(zoneConfig?.configVersion ?? 0) +
      Number((cameraConfig as any)?.configVersion ?? 0);

    const result: EffectiveSafetyConfigResultDto = {
      siteId,
      siteName: site.name,
      siteCode: site.code,
      zoneId: resolvedZoneId,
      cameraId: camera ? camera.id : null,
      cameraName: camera ? camera.name : null,
      cameraCode: camera ? camera.code : null,
      confidenceThreshold,
      helmetConfirmationDuration,
      confirmationDuration: helmetConfirmationDuration,
      vestConfirmationDuration,
      restrictedAreaConfirmationDuration,
      cooldownDuration,
      rules: {
        enableNoHelmet,
        enableNoVest,
        enableRestrictedArea,
      },
      ruleConfigs: effectiveRuleConfigs,
      configVersion,
      modelVersion,
      restrictedAreas,
      source,
      resolvedAt: new Date().toISOString(),
      captureFps,
      roiPolygon,
      roiPolygons,
      motionSensitivity,
    };

    // Cache kết quả với hierarchical key để khi invalidate site sẽ tự động dọn sạch zone & camera
    const finalCacheKey = camera
      ? `effective:site:${siteId}:camera:${camera.id}`
      : resolvedZoneId
        ? `effective:site:${siteId}:zone:${resolvedZoneId}`
        : `effective:site:${siteId}`;
    this.cache.set(finalCacheKey, result);

    return result;
  }

  // ── 5. Cache Management ───────────────────────────────────────────────────
  async invalidateCache(
    siteId?: string,
    cameraId?: string,
    user?: SafetyRuleActorContext,
    token?: string,
  ): Promise<void> {
    if (!siteId && !cameraId) {
      throw new AppError(
        "Phải cung cấp ít nhất siteId hoặc cameraId để xóa cache",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    if (siteId) {
      this.assertSiteAccess(siteId, user);
    }

    if (cameraId && user && user.role !== ROLES.ADMIN) {
      const camera = await this.cameraClient.findCameraById(cameraId, token);
      if (!camera) {
        throw new AppError("Không tìm thấy camera", 404, ERROR_CODE.NOT_FOUND);
      }
      this.assertSiteAccess(camera.siteId, user);
    }

    this.clearCache(siteId, cameraId);
  }

  clearCache(siteId?: string, cameraId?: string): void {
    if (!siteId && !cameraId) {
      // SEC-15: Prevent unconstrained company-wide cache purge triggering DB stampede
      throw new AppError(
        "Phải cung cấp ít nhất siteId hoặc cameraId để xóa cache",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }
    if (siteId) {
      this.cache.invalidateSite(siteId);
    }
    if (cameraId) {
      this.cache.invalidateCamera(cameraId);
    }
  }
}

export const safetyRuleService = new SafetyRuleService();
