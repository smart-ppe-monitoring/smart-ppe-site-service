import { SiteRepository, siteRepository } from "./site.repository";
import { AppError } from "../../common/errors/app-error";
import { ERROR_CODE } from "../../common/errors/error-code";
import {
  CreateSiteDto,
  UpdateSiteDto,
  SiteQueryDto,
  CreateZoneDto,
  UpdateZoneDto,
  ZoneQueryDto,
  UpdateSiteSafetyConfigDto,
  CreateRestrictedAreaDto,
  UpdateRestrictedAreaDto,
  RestrictedAreaQueryDto,
} from "./site.dto";
import { DEFAULT_SAFETY_CONFIG, SITE_STATUS } from "../../common/constants/site.constant";
import { PERMISSIONS } from "../../common/constants/permission.constant";
import { ROLES } from "../../common/constants/role.constant";
import { formatPaginationMeta } from "../../common/helpers/pagination.helper";
import {
  AUDIT_ACTION,
  AUDIT_TARGET_TYPE,
} from "../../common/constants/audit-log.constant";
import {
  SafetyRuleCacheService,
  safetyRuleCacheService,
} from "../safety-rule/safety-rule-cache.service";
import {
  CameraServiceClient,
  cameraServiceClient,
} from "../../clients/camera.client";
import {
  ReportingServiceClient,
  reportingServiceClient,
} from "../../clients/reporting.client";
import {
  IdentityServiceClient,
  identityServiceClient,
} from "../../clients/identity.client";
import { assertSiteActive } from "./site-status.guard";
import { CAMERA_SYNC_EVENT } from "./camera-sync.outbox";

export interface UserContext {
  id?: string;
  email?: string;
  role?: string;
  roleId?: string;
  siteId?: string | null;
  siteIds?: string[];
  permissions?: string[];
}

export interface SiteAuditLogger {
  recordLog(data: {
    actorId?: string;
    action: string;
    targetType: string;
    targetId: string;
    details?: any;
    ipAddress?: string;
    userAgent?: string;
  }): Promise<any>;
}

/**
 * SEC-32: Default Site Audit Logger thực hiện ghi nhật ký kiểm toán có cấu trúc (JSON Structured Logging)
 * ngăn chặn tình trạng thất thoát audit logs khi site service vận hành.
 */
export class DefaultSiteAuditLogger implements SiteAuditLogger {
  async recordLog(data: {
    actorId?: string;
    action: string;
    targetType: string;
    targetId: string;
    details?: any;
    ipAddress?: string;
    userAgent?: string;
  }): Promise<any> {
    const logEntry = {
      timestamp: new Date().toISOString(),
      service: "site-service",
      actorId: data.actorId || "SYSTEM",
      action: data.action,
      targetType: data.targetType,
      targetId: data.targetId,
      details: data.details,
      ipAddress: data.ipAddress,
      userAgent: data.userAgent,
    };
    console.log(`[AUDIT] ${JSON.stringify(logEntry)}`);
    return logEntry;
  }
}

export const defaultSiteAuditLogger = new DefaultSiteAuditLogger();

export class SiteService {
  private readonly repository: SiteRepository;
  private readonly audit?: SiteAuditLogger;
  private readonly cache: SafetyRuleCacheService;
  private readonly cameraClient: Pick<
    CameraServiceClient,
    "notifySiteDeleted" | "notifyZoneDeleted"
  >;
  private readonly reportingClient: Pick<
    ReportingServiceClient,
    "findActiveModelVersion"
  >;
  private readonly identityClient: Pick<
    IdentityServiceClient,
    "notifySiteDeleted"
  >;

  constructor(
    repository?: SiteRepository,
    audit?: SiteAuditLogger,
    cache?: SafetyRuleCacheService,
    cameraClient?: Pick<
      CameraServiceClient,
      "notifySiteDeleted" | "notifyZoneDeleted"
    >,
    reportingClient?: Pick<ReportingServiceClient, "findActiveModelVersion">,
    identityClient?: Pick<IdentityServiceClient, "notifySiteDeleted">,
  ) {
    this.repository = repository || siteRepository;
    this.audit = audit !== undefined ? audit : defaultSiteAuditLogger;
    this.cache = cache || safetyRuleCacheService;
    this.cameraClient = cameraClient || cameraServiceClient;
    this.reportingClient = reportingClient || reportingServiceClient;
    this.identityClient = identityClient || identityServiceClient;
  }

  /**
   * Resolves list of siteIds allowed for caller.
   * Returns null if unrestricted (e.g. Admin or internal caller without user context).
   */
  private getAllowedSiteIds(user?: UserContext): string[] | null {
    if (!user) return null;
    if (user.role === ROLES.ADMIN || user.role === "ADMIN") return null;

    const allowed = new Set<string>();
    if (user.siteId) {
      allowed.add(user.siteId);
    }
    if (Array.isArray(user.siteIds)) {
      for (const sid of user.siteIds) {
        if (sid) allowed.add(sid);
      }
    }
    return Array.from(allowed);
  }

  /**
   * Asserts caller has access to the specified siteId.
   */
  private assertSiteAccess(siteId?: string | null, user?: UserContext): void {
    const allowed = this.getAllowedSiteIds(user);
    if (allowed === null) {
      return;
    }
    if (!siteId || !allowed.includes(siteId)) {
      throw new AppError(
        "Bạn không có quyền truy cập hoặc thực hiện thao tác trên công trường này",
        403,
        ERROR_CODE.FORBIDDEN,
      );
    }
  }

  /**
   * SEC-14: Asserts that the site is active and not archived, completed, or inactive.
   */
  private assertSiteActive(site: { status?: string | null }): void {
    assertSiteActive(site);
  }

  private canManageAiModel(user?: UserContext): boolean {
    if (!user) return true;
    if (user.role === ROLES.ADMIN || user.role === "ADMIN") return true;
    return Boolean(user.permissions?.includes(PERMISSIONS.PPE_MODEL_MANAGE));
  }

  /**
   * Gửi cascade sang camera-service ngay sau khi xóa; nếu thành công thì đánh dấu outbox DELIVERED,
   * nếu thất bại bản ghi outbox vẫn PENDING để CameraSyncOutboxRelay gửi lại.
   */
  private async dispatchCameraSync<T extends { notified: boolean }>(
    eventType: (typeof CAMERA_SYNC_EVENT)[keyof typeof CAMERA_SYNC_EVENT],
    aggregateId: string,
    send: () => Promise<T>,
  ): Promise<T | null> {
    try {
      const res = await send();
      if (res?.notified) {
        await this.repository.markCameraSyncDelivered?.(eventType, aggregateId);
        return res;
      }
      console.warn(
        `[SiteService] camera-service chưa xác nhận ${eventType} ${aggregateId}; outbox sẽ gửi lại.`,
      );
      return res;
    } catch (err: unknown) {
      console.warn(
        `[SiteService] Failed to notify camera-service for ${eventType} ${aggregateId}:`,
        (err as Error)?.message || err,
      );
      return null;
    }
  }

  // ── Site Operations ────────────────────────────────────────────────────────
  async createSite(data: CreateSiteDto, actorId?: string, user?: UserContext) {
    if (user && user.role !== ROLES.ADMIN && user.role !== "ADMIN") {
      throw new AppError(
        "Chỉ Quản trị viên mới có quyền tạo công trường mới",
        403,
        ERROR_CODE.FORBIDDEN,
      );
    }
    const existing = await this.repository.findSiteByCode(data.code);
    if (existing) {
      throw new AppError(
        `Công trường với mã '${data.code.toUpperCase()}' đã tồn tại trong hệ thống`,
        409,
        ERROR_CODE.DUPLICATE_ENTRY,
      );
    }

    const created = await this.repository.createSite(data);

    // Ghi AuditLog tạo mới công trường
    await this.audit?.recordLog({
      actorId,
      action: AUDIT_ACTION.CREATE_PPE_SITE,
      targetType: AUDIT_TARGET_TYPE.PPE_SITE,
      targetId: created.id,
      details: {
        code: created.code,
        name: created.name,
      },
    });

    return created;
  }

  async findSiteById(
    id: string,
    user?: UserContext,
    options?: {
      includeZones?: boolean;
      includeSafetyConfigs?: boolean;
      zonesLimit?: number;
    },
  ) {
    this.assertSiteAccess(id, user);
    const site = options
      ? await this.repository.findSiteById(id, options)
      : await this.repository.findSiteById(id);
    if (!site) {
      throw new AppError(
        "Không tìm thấy công trường",
        404,
        ERROR_CODE.NOT_FOUND,
      );
    }
    return site;
  }

  async findAllSites(query: SiteQueryDto, user?: UserContext) {
    const allowed = this.getAllowedSiteIds(user);
    if (allowed !== null) {
      if (allowed.length === 0) {
        return {
          data: [],
          meta: formatPaginationMeta(
            Number(query.page) || 1,
            Number(query.limit) || 20,
            0,
          ),
        };
      }
      return this.repository.findAllSites({
        ...query,
        siteIds: allowed,
      } as any);
    }
    return this.repository.findAllSites(query);
  }

  async updateSite(id: string, data: UpdateSiteDto, actorId?: string, user?: UserContext) {
    this.assertSiteAccess(id, user);
    const site = await this.findSiteById(id, user);

    // SEC-16: Compare merged effective startDate and endDate to prevent chronological inversion
    if (data.startDate !== undefined || data.endDate !== undefined) {
      const effectiveStart = data.startDate !== undefined
        ? (data.startDate ? new Date(data.startDate) : null)
        : (site.startDate ? new Date(site.startDate) : null);
      const effectiveEnd = data.endDate !== undefined
        ? (data.endDate ? new Date(data.endDate) : null)
        : (site.endDate ? new Date(site.endDate) : null);

      if (effectiveStart && effectiveEnd && effectiveEnd < effectiveStart) {
        throw new AppError(
          "Ngày kết thúc phải lớn hơn hoặc bằng ngày bắt đầu",
          400,
          ERROR_CODE.VALIDATION_ERROR,
        );
      }
    }

    if (data.code) {
      const existing = await this.repository.findSiteByCode(data.code);
      if (existing && existing.id !== id) {
        throw new AppError(
          `Mã công trường '${data.code.toUpperCase()}' đã được sử dụng bởi công trường khác`,
          409,
          ERROR_CODE.DUPLICATE_ENTRY,
        );
      }
    }

    const updated = await this.repository.updateSite(id, data);
    this.cache?.invalidateSite?.(id);

    // Ghi AuditLog cập nhật công trường
    await this.audit?.recordLog({
      actorId,
      action: AUDIT_ACTION.UPDATE_PPE_SITE,
      targetType: AUDIT_TARGET_TYPE.PPE_SITE,
      targetId: id,
      details: data as Record<string, unknown>,
    });

    return updated;
  }

  async deleteSite(id: string, force = false, actorId?: string, user?: UserContext) {
    if (force && user && user.role !== ROLES.ADMIN && user.role !== "ADMIN") {
      throw new AppError(
        "Chỉ Quản trị viên mới có quyền xóa vĩnh viễn công trường",
        403,
        ERROR_CODE.FORBIDDEN,
      );
    }
    this.assertSiteAccess(id, user);
    const site = await this.findSiteById(id, user);

    const hasChildren =
      (site._count?.zones && site._count.zones > 0) ||
      (site._count?.restrictedAreas && site._count.restrictedAreas > 0);

    if (hasChildren && !force) {
      throw new AppError(
        `Không thể xóa công trường đang chứa ${site._count?.zones || 0} phân khu và ${
          site._count?.restrictedAreas || 0
        } vùng hạn chế. Vui lòng chuyển trạng thái sang ARCHIVED hoặc xóa các phân khu trước.`,
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    // SEC-20: If not explicitly forced, soft-delete / archive the site to preserve forensic integrity and avoid orphaning remote incidents
    if (!force) {
      return this.archiveSite(id, user);
    }

    const cameraSyncPayload = {
      siteId: id,
      deletedAt: new Date().toISOString(),
      reason: "SITE_FORCE_DELETED",
    };
    const deleted = await this.repository.deleteSite(id, cameraSyncPayload);
    this.cache?.invalidateSite?.(id);

    const syncResult = await this.dispatchCameraSync(CAMERA_SYNC_EVENT.SITE_DELETED, id, () =>
      this.cameraClient.notifySiteDeleted(cameraSyncPayload),
    );
    if (Array.isArray(syncResult?.affectedCameraIds) && syncResult.affectedCameraIds.length > 0) {
      await this.repository.deleteCameraSafetyConfigsByCameraIds?.(syncResult.affectedCameraIds);
    }

    // Best-effort notify Identity Service to unassign deleted siteId from users
    await this.identityClient.notifySiteDeleted?.(id).catch((err: unknown) => {
      console.warn(
        `[SiteService] Failed to notify identity-service for site delete ${id}:`,
        (err as Error)?.message || err,
      );
    });

    // Ghi AuditLog xóa công trường
    await this.audit?.recordLog({
      actorId,
      action: AUDIT_ACTION.DELETE_PPE_SITE,
      targetType: AUDIT_TARGET_TYPE.PPE_SITE,
      targetId: id,
      details: {
        code: site.code,
        name: site.name,
      },
    });

    return deleted;
  }

  async checkSitesExist(siteIds: string[]): Promise<{
    exists: boolean;
    existingIds: string[];
    missingIds: string[];
  }> {
    const uniqueIds = Array.from(new Set(siteIds.filter(Boolean)));
    if (uniqueIds.length === 0) {
      return { exists: true, existingIds: [], missingIds: [] };
    }
    const existingIds = await this.repository.findExistingSiteIds(uniqueIds);
    const existingSet = new Set(existingIds);
    const missingIds = uniqueIds.filter((sid) => !existingSet.has(sid));
    return {
      exists: missingIds.length === 0,
      existingIds,
      missingIds,
    };
  }

  async getInternalSiteCatalog() {
    return this.repository.findActiveSiteCatalog();
  }

  async archiveSite(id: string, user?: UserContext) {
    this.assertSiteAccess(id, user);
    const site = await this.findSiteById(id, user);
    const archived = await this.repository.archiveSite(id);
    this.cache?.invalidateSite?.(id);

    await this.audit?.recordLog({
      actorId: user?.id,
      action: AUDIT_ACTION.UPDATE_PPE_SITE,
      targetType: AUDIT_TARGET_TYPE.PPE_SITE,
      targetId: id,
      details: {
        code: site.code,
        name: site.name,
        status: SITE_STATUS.ARCHIVED,
      },
    });

    return archived;
  }

  // ── Zone Operations ────────────────────────────────────────────────────────
  async createZone(data: CreateZoneDto, user?: UserContext) {
    this.assertSiteAccess(data.siteId, user);
    const site = await this.findSiteById(data.siteId, user);
    this.assertSiteActive(site);

    const existing = await this.repository.findZoneByCode(
      data.siteId,
      data.code,
    );
    if (existing) {
      throw new AppError(
        `Phân khu với mã '${data.code.toUpperCase()}' đã tồn tại trong công trường này`,
        409,
        ERROR_CODE.DUPLICATE_ENTRY,
      );
    }

    const created = await this.repository.createZone(data);
    this.cache?.invalidateSite?.(data.siteId);
    return created;
  }

  async findZoneById(id: string, user?: UserContext) {
    const zone = await this.repository.findZoneById(id);
    if (!zone) {
      throw new AppError(
        "Không tìm thấy phân khu",
        404,
        ERROR_CODE.NOT_FOUND,
      );
    }
    this.assertSiteAccess(zone.siteId, user);
    return zone;
  }

  async findAllZones(query: ZoneQueryDto, user?: UserContext) {
    if (query.siteId) {
      this.assertSiteAccess(query.siteId, user);
      await this.findSiteById(query.siteId, user);
    } else {
      const allowed = this.getAllowedSiteIds(user);
      if (allowed !== null) {
        if (allowed.length === 0) {
          return {
            data: [],
            meta: formatPaginationMeta(
              Number(query.page) || 1,
              Number(query.limit) || 20,
              0,
            ),
          };
        }
        return this.repository.findAllZones({
          ...query,
          siteIds: allowed,
        } as any);
      }
    }
    return this.repository.findAllZones(query);
  }

  async updateZone(id: string, data: UpdateZoneDto, user?: UserContext) {
    const zone = await this.findZoneById(id, user);
    this.assertSiteActive(zone.site ?? {});

    if (data.code) {
      const existing = await this.repository.findZoneByCode(
        zone.siteId,
        data.code,
      );
      if (existing && existing.id !== id) {
        throw new AppError(
          `Mã phân khu '${data.code.toUpperCase()}' đã được sử dụng trong công trường này`,
          409,
          ERROR_CODE.DUPLICATE_ENTRY,
        );
      }
    }

    const updated = await this.repository.updateZone(id, data);
    this.cache?.invalidateSite?.(zone.siteId);
    return updated;
  }

  async deleteZone(id: string, force = false, user?: UserContext) {
    const zone = await this.findZoneById(id, user);
    this.assertSiteActive(zone.site ?? {});

    const count =
      Array.isArray(zone.restrictedAreas)
        ? zone.restrictedAreas.length
        : (zone._count?.restrictedAreas || 0);

    if (count > 0 && !force) {
      throw new AppError(
        `Không thể xóa phân khu đang chứa ${count} vùng hạn chế. Vui lòng chuyển hoặc xóa các vùng hạn chế trước để tránh thăng hạng ngoài ý muốn lên toàn công trường.`,
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    const cameraSyncPayload = {
      zoneId: id,
      siteId: zone.siteId,
      deletedAt: new Date().toISOString(),
    };
    const deleted = await this.repository.deleteZone(id, cameraSyncPayload);
    this.cache?.invalidateSite?.(zone.siteId);

    await this.dispatchCameraSync(CAMERA_SYNC_EVENT.ZONE_DELETED, id, () =>
      this.cameraClient.notifyZoneDeleted(cameraSyncPayload),
    );

    return deleted;
  }

  // ── Safety Config Operations ───────────────────────────────────────────────
  async getSafetyConfig(siteId: string, user?: UserContext) {
    this.assertSiteAccess(siteId, user);
    await this.findSiteById(siteId, user);

    const config = await this.repository.findSafetyConfigBySiteId(siteId);
    if (!config) {
      // Tự động khởi tạo nếu chưa có
      return this.repository.upsertSafetyConfig(siteId, {
        confidenceThreshold: DEFAULT_SAFETY_CONFIG.confidenceThreshold,
        helmetConfirmationDuration:
          DEFAULT_SAFETY_CONFIG.helmetConfirmationDuration,
        confirmationDuration: DEFAULT_SAFETY_CONFIG.helmetConfirmationDuration,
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

    return config;
  }

  async updateSafetyConfig(
    siteId: string,
    data: UpdateSiteSafetyConfigDto,
    updatedBy?: string,
    user?: UserContext,
    token?: string,
  ) {
    this.assertSiteAccess(siteId, user);
    const site = await this.findSiteById(siteId, user);
    this.assertSiteActive(site);

    if (data.modelVersionId !== undefined) {
      const existingConfig =
        typeof this.repository.findSafetyConfigBySiteId === "function"
          ? await this.repository.findSafetyConfigBySiteId(siteId)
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

    const result = await this.repository.upsertSafetyConfig(siteId, data, updatedBy);
    this.cache.invalidateSite(siteId);
    if (typeof (this.cache as any).publishRulesUpdated === "function") {
      (this.cache as any).publishRulesUpdated({
        siteId,
        configVersion: Number((result as any)?.configVersion ?? 1),
      });
    }

    await this.audit?.recordLog({
      actorId: updatedBy,
      action: AUDIT_ACTION.UPDATE_PPE_SAFETY_CONFIG,
      targetType: AUDIT_TARGET_TYPE.PPE_SAFETY_CONFIG,
      targetId: siteId,
      details: {
        siteName: site.name,
        siteCode: site.code,
        changes: data,
      },
    });

    return result;
  }

  // ── Restricted Area Operations ─────────────────────────────────────────────
  async createRestrictedArea(data: CreateRestrictedAreaDto, user?: UserContext) {
    this.assertSiteAccess(data.siteId, user);
    const site = await this.findSiteById(data.siteId, user);
    this.assertSiteActive(site);

    // SEC-13: Validate zone belongs to target site using repository query to avoid 404 confusion
    if (data.zoneId) {
      const zone = await this.repository.findZoneById(data.zoneId);
      if (!zone || zone.siteId !== data.siteId) {
        throw new AppError(
          "Phân khu được chỉ định không tồn tại hoặc không thuộc công trường này",
          400,
          ERROR_CODE.VALIDATION_ERROR,
        );
      }
    }

    const created = await this.repository.createRestrictedArea(data);
    this.cache?.invalidateSite?.(data.siteId);
    if (typeof (this.cache as any)?.publishRulesUpdated === "function") {
      (this.cache as any).publishRulesUpdated({
        siteId: data.siteId,
        zoneId: data.zoneId ?? undefined,
      });
    }
    return created;
  }

  async findRestrictedAreaById(id: string, user?: UserContext) {
    const area = await this.repository.findRestrictedAreaById(id);
    if (!area) {
      throw new AppError(
        "Không tìm thấy vùng hạn chế",
        404,
        ERROR_CODE.NOT_FOUND,
      );
    }
    this.assertSiteAccess(area.siteId, user);
    return area;
  }

  async findAllRestrictedAreas(
    query: RestrictedAreaQueryDto,
    user?: UserContext,
  ) {
    if (query.siteId) {
      this.assertSiteAccess(query.siteId, user);
      await this.findSiteById(query.siteId, user);
    } else {
      const allowed = this.getAllowedSiteIds(user);
      if (allowed !== null) {
        if (allowed.length === 0) {
          return {
            data: [],
            meta: formatPaginationMeta(
              Number(query.page) || 1,
              Number(query.limit) || 20,
              0,
            ),
          };
        }
        return this.repository.findAllRestrictedAreas({
          ...query,
          siteIds: allowed,
        } as any);
      }
    }
    return this.repository.findAllRestrictedAreas(query);
  }

  async findRestrictedAreasByZone(
    zoneId: string,
    query: RestrictedAreaQueryDto,
    user?: UserContext,
  ) {
    const zone = await this.findZoneById(zoneId, user);
    this.assertSiteAccess(zone.siteId, user);
    return this.repository.findAllRestrictedAreas({
      ...query,
      siteId: zone.siteId,
      zoneId,
    });
  }

  async updateRestrictedArea(id: string, data: UpdateRestrictedAreaDto, user?: UserContext) {
    const area = await this.findRestrictedAreaById(id, user);
    this.assertSiteActive(area.site ?? {});

    if (data.zoneId) {
      const zone = await this.repository.findZoneById(data.zoneId);
      if (!zone || zone.siteId !== area.siteId) {
        throw new AppError(
          "Phân khu được chỉ định không tồn tại hoặc không thuộc công trường của vùng hạn chế này",
          400,
          ERROR_CODE.VALIDATION_ERROR,
        );
      }
    }

    const updated = await this.repository.updateRestrictedArea(id, data);
    this.cache?.invalidateSite?.(area.siteId);
    if (typeof (this.cache as any)?.publishRulesUpdated === "function") {
      (this.cache as any).publishRulesUpdated({
        siteId: area.siteId,
        zoneId: data.zoneId ?? area.zoneId ?? undefined,
      });
    }
    return updated;
  }

  async deleteRestrictedArea(id: string, user?: UserContext) {
    const area = await this.findRestrictedAreaById(id, user);
    this.assertSiteActive(area.site ?? {});
    const deleted = await this.repository.deleteRestrictedArea(id);
    this.cache?.invalidateSite?.(area.siteId);
    if (typeof (this.cache as any)?.publishRulesUpdated === "function") {
      (this.cache as any).publishRulesUpdated({
        siteId: area.siteId,
        zoneId: area.zoneId ?? undefined,
      });
    }
    return deleted;
  }
}

export const siteService = new SiteService();
