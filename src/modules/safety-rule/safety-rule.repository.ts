import { sitePrisma } from "../../database/site.client";
import {
  UpdateSiteSafetyConfigDto,
  UpdateZoneSafetyConfigDto,
  UpdateCameraSafetyConfigDto,
  ResolvedRestrictedAreaDto,
} from "./safety-rule.dto";
import { DEFAULT_SAFETY_CONFIG } from "./safety-rule.constant";
import { mergeAndSyncRuleConfigs } from "./rule-config.helper";
import {
  AUDIT_TARGET_TYPE,
  AuditAction,
} from "../../common/constants/audit-log.constant";

export interface SafetyAuditLogger {
  createAuditLog(data: any): Promise<any>;
}

/**
 * SEC-32: Default Safety Audit Logger thực hiện ghi nhật ký kiểm toán có cấu trúc (JSON Structured Logging)
 * ngăn chặn tình trạng thất thoát audit logs khi cập nhật cấu hình an toàn.
 */
export class DefaultSafetyAuditLogger implements SafetyAuditLogger {
  async createAuditLog(data: any): Promise<any> {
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

export const defaultSafetyAuditLogger = new DefaultSafetyAuditLogger();

/**
 * SafetyRuleRepository — Tầng truy cập dữ liệu thuần túy cho Site & Safety Config
 *
 * Tuân thủ Clean Architecture (5 Layers) & Database-per-Service:
 * - Chỉ tương tác trực tiếp với ppe_site_db qua sitePrisma.
 * - KHÔNG chứa logic gọi HTTP fetch hay truy vấn chéo database khác.
 */
export class SafetyRuleRepository {
  private readonly siteDb = sitePrisma;
  private readonly rbacRepo?: SafetyAuditLogger;

  constructor(rbacRepo?: SafetyAuditLogger) {
    this.rbacRepo = rbacRepo !== undefined ? rbacRepo : defaultSafetyAuditLogger;
  }

  // ── Site & Site Safety Config ──────────────────────────────────────────────
  async findSiteById(siteId: string) {
    return this.siteDb.site.findUnique({
      where: { id: siteId },
      select: {
        id: true,
        name: true,
        code: true,
        status: true,
      },
    });
  }

  async findSiteSafetyConfig(siteId: string) {
    return this.siteDb.siteSafetyConfig.findUnique({
      where: { siteId },
    });
  }

  async upsertSiteSafetyConfig(
    siteId: string,
    data: UpdateSiteSafetyConfigDto,
    updatedBy?: string,
  ) {
    const existing =
      typeof this.siteDb.siteSafetyConfig?.findUnique === "function"
        ? await this.siteDb.siteSafetyConfig.findUnique({
            where: { siteId },
          })
        : null;
    const helmetConfirm =
      data.helmetConfirmationDuration !== undefined
        ? data.helmetConfirmationDuration
        : data.confirmationDuration;

    const synced = mergeAndSyncRuleConfigs(
      (existing as any)?.ruleConfigs,
      data.ruleConfigs,
      {
        confidenceThreshold: data.confidenceThreshold,
        helmetConfirmationDuration: helmetConfirm,
        vestConfirmationDuration: data.vestConfirmationDuration,
        restrictedAreaConfirmationDuration:
          data.restrictedAreaConfirmationDuration,
        cooldownDuration: data.cooldownDuration,
        enableNoHelmet: data.enableNoHelmet,
        enableNoVest: data.enableNoVest,
        enableRestrictedArea: data.enableRestrictedArea,
      },
      false,
    );

    const f = synced.flat;

    return this.siteDb.siteSafetyConfig.upsert({
      where: { siteId },
      update: {
        ...(f.confidenceThreshold !== undefined && f.confidenceThreshold !== null && {
          confidenceThreshold: f.confidenceThreshold,
        }),
        ...(f.helmetConfirmationDuration !== undefined && f.helmetConfirmationDuration !== null && {
          helmetConfirmationDuration: f.helmetConfirmationDuration,
        }),
        ...(f.vestConfirmationDuration !== undefined && f.vestConfirmationDuration !== null && {
          vestConfirmationDuration: f.vestConfirmationDuration,
        }),
        ...(f.restrictedAreaConfirmationDuration !== undefined && f.restrictedAreaConfirmationDuration !== null && {
          restrictedAreaConfirmationDuration: f.restrictedAreaConfirmationDuration,
        }),
        ...(f.cooldownDuration !== undefined && f.cooldownDuration !== null && {
          cooldownDuration: Math.round(f.cooldownDuration),
        }),
        ...(f.enableNoHelmet !== undefined && f.enableNoHelmet !== null && {
          enableNoHelmet: f.enableNoHelmet,
        }),
        ...(f.enableNoVest !== undefined && f.enableNoVest !== null && {
          enableNoVest: f.enableNoVest,
        }),
        ...(f.enableRestrictedArea !== undefined && f.enableRestrictedArea !== null && {
          enableRestrictedArea: f.enableRestrictedArea,
        }),
        ruleConfigs: synced.ruleConfigs as any,
        configVersion: { increment: 1 },
        ...(data.modelVersionId !== undefined && {
          modelVersionId: data.modelVersionId,
        }),
        updatedBy: updatedBy || undefined,
      },
      create: {
        siteId,
        confidenceThreshold:
          f.confidenceThreshold ?? DEFAULT_SAFETY_CONFIG.confidenceThreshold,
        helmetConfirmationDuration:
          f.helmetConfirmationDuration ??
          DEFAULT_SAFETY_CONFIG.helmetConfirmationDuration,
        vestConfirmationDuration:
          f.vestConfirmationDuration ??
          DEFAULT_SAFETY_CONFIG.vestConfirmationDuration,
        // Payload cũ thiếu trường vùng cấm -> kế thừa thời gian xác nhận Mũ (giữ hành vi cũ)
        restrictedAreaConfirmationDuration:
          f.restrictedAreaConfirmationDuration ??
          f.helmetConfirmationDuration ??
          DEFAULT_SAFETY_CONFIG.restrictedAreaConfirmationDuration,
        cooldownDuration:
          f.cooldownDuration !== undefined && f.cooldownDuration !== null
            ? Math.round(f.cooldownDuration)
            : DEFAULT_SAFETY_CONFIG.cooldownDuration,
        enableNoHelmet:
          f.enableNoHelmet ?? DEFAULT_SAFETY_CONFIG.enableNoHelmet,
        enableNoVest: f.enableNoVest ?? DEFAULT_SAFETY_CONFIG.enableNoVest,
        enableRestrictedArea:
          f.enableRestrictedArea ?? DEFAULT_SAFETY_CONFIG.enableRestrictedArea,
        ruleConfigs: synced.ruleConfigs as any,
        configVersion: 1,
        modelVersionId: data.modelVersionId ?? null,
        updatedBy: updatedBy || null,
      },
    });
  }

  // ── Zone & Zone Safety Config (3-Tier Policy) ──────────────────────────────
  async findZoneById(zoneId: string) {
    return this.siteDb.zone.findUnique({
      where: { id: zoneId },
      select: {
        id: true,
        siteId: true,
        name: true,
        code: true,
        status: true,
      },
    });
  }

  async findZoneSafetyConfig(zoneId: string) {
    const db = this.siteDb as any;
    if (!db.zoneSafetyConfig || typeof db.zoneSafetyConfig.findUnique !== "function") {
      return null;
    }
    return db.zoneSafetyConfig.findUnique({
      where: { zoneId },
    });
  }

  async upsertZoneSafetyConfig(
    zoneId: string,
    data: UpdateZoneSafetyConfigDto,
    updatedBy?: string,
  ) {
    const db = this.siteDb as any;
    const existing = await db.zoneSafetyConfig.findUnique({
      where: { zoneId },
    });
    const synced = mergeAndSyncRuleConfigs(
      existing?.ruleConfigs,
      data.ruleConfigs,
      {},
      true,
    );
    return db.zoneSafetyConfig.upsert({
      where: { zoneId },
      update: {
        ...(data.ruleConfigs !== undefined ? { ruleConfigs: synced.ruleConfigs } : {}),
        ...(data.modelVersionId !== undefined
          ? { modelVersionId: data.modelVersionId }
          : {}),
        configVersion: { increment: 1 },
        ...(updatedBy ? { updatedBy } : {}),
      },
      create: {
        zoneId,
        ruleConfigs: synced.ruleConfigs,
        modelVersionId: data.modelVersionId ?? null,
        configVersion: 1,
        updatedBy: updatedBy || null,
      },
    });
  }

  async deleteZoneSafetyConfig(zoneId: string) {
    const db = this.siteDb as any;
    if (!db.zoneSafetyConfig || typeof db.zoneSafetyConfig.deleteMany !== "function") {
      return { count: 0 };
    }
    return db.zoneSafetyConfig.deleteMany({
      where: { zoneId },
    });
  }

  // ── Restricted Areas (Site DB) ─────────────────────────────────────────────
  async findRestrictedAreas(
    siteId: string,
    zoneId?: string | null,
  ): Promise<ResolvedRestrictedAreaDto[]> {
    const where: Record<string, unknown> = {
      siteId,
      status: "ACTIVE",
    };

    if (zoneId) {
      where.OR = [{ zoneId }, { zoneId: null }];
    }

    const areas = await this.siteDb.restrictedArea.findMany({
      where: where as any,
      select: {
        id: true,
        name: true,
        zoneId: true,
        boundary: true,
        status: true,
      },
    });

    return areas;
  }

  // ── Camera Safety Config (Site DB - Cách 1) ────────────────────────────────
  async findCameraSafetyConfig(cameraId: string) {
    return (this.siteDb as any).cameraSafetyConfig.findUnique({
      where: { cameraId },
    });
  }

  async upsertCameraSafetyConfig(
    cameraId: string,
    data: UpdateCameraSafetyConfigDto,
    updatedBy?: string,
  ) {
    const existing =
      typeof (this.siteDb as any).cameraSafetyConfig?.findUnique === "function"
        ? await (this.siteDb as any).cameraSafetyConfig.findUnique({
            where: { cameraId },
          })
        : null;
    const helmetConfirm =
      data.helmetConfirmationDuration !== undefined
        ? data.helmetConfirmationDuration
        : data.confirmationDuration;

    const synced = mergeAndSyncRuleConfigs(
      existing?.ruleConfigs,
      data.ruleConfigs,
      {
        confidenceThreshold: data.confidenceThreshold,
        helmetConfirmationDuration: helmetConfirm,
        vestConfirmationDuration: data.vestConfirmationDuration,
        restrictedAreaConfirmationDuration:
          data.restrictedAreaConfirmationDuration,
        cooldownDuration: data.cooldownDuration,
        enableNoHelmet: data.enableNoHelmet,
        enableNoVest: data.enableNoVest,
        enableRestrictedArea: data.enableRestrictedArea,
      },
      true,
    );
    const f = synced.flat;

    const updateData: Record<string, unknown> = {
      ruleConfigs: synced.ruleConfigs,
      configVersion: { increment: 1 },
    };
    if (f.confidenceThreshold !== undefined) {
      updateData.confidenceThreshold = f.confidenceThreshold;
    }
    if (f.helmetConfirmationDuration !== undefined) {
      updateData.helmetConfirmationDuration = f.helmetConfirmationDuration;
    }
    if (f.vestConfirmationDuration !== undefined) {
      updateData.vestConfirmationDuration = f.vestConfirmationDuration;
    }
    if (f.restrictedAreaConfirmationDuration !== undefined) {
      updateData.restrictedAreaConfirmationDuration =
        f.restrictedAreaConfirmationDuration;
    }
    if (f.cooldownDuration !== undefined) {
      updateData.cooldownDuration =
        f.cooldownDuration !== null ? Math.round(f.cooldownDuration) : null;
    }
    if (f.enableNoHelmet !== undefined) {
      updateData.enableNoHelmet = f.enableNoHelmet;
    }
    if (f.enableNoVest !== undefined) {
      updateData.enableNoVest = f.enableNoVest;
    }
    if (f.enableRestrictedArea !== undefined) {
      updateData.enableRestrictedArea = f.enableRestrictedArea;
    }
    if (data.modelVersionId !== undefined) {
      updateData.modelVersionId = data.modelVersionId;
    }
    if (updatedBy) {
      updateData.updatedBy = updatedBy;
    }

    return (this.siteDb as any).cameraSafetyConfig.upsert({
      where: { cameraId },
      update: updateData,
      create: {
        cameraId,
        confidenceThreshold: f.confidenceThreshold ?? null,
        helmetConfirmationDuration: f.helmetConfirmationDuration ?? null,
        vestConfirmationDuration: f.vestConfirmationDuration ?? null,
        restrictedAreaConfirmationDuration:
          f.restrictedAreaConfirmationDuration ?? null,
        cooldownDuration:
          f.cooldownDuration !== undefined && f.cooldownDuration !== null
            ? Math.round(f.cooldownDuration)
            : null,
        enableNoHelmet: f.enableNoHelmet ?? null,
        enableNoVest: f.enableNoVest ?? null,
        enableRestrictedArea: f.enableRestrictedArea ?? null,
        ruleConfigs: synced.ruleConfigs,
        configVersion: 1,
        modelVersionId: data.modelVersionId ?? null,
        updatedBy: updatedBy || null,
      },
    });
  }

  async deleteCameraSafetyConfig(cameraId: string) {
    return (this.siteDb as any).cameraSafetyConfig.deleteMany({
      where: { cameraId },
    });
  }

  // ── Audit Logs ─────────────────────────────────────────────────────────────
  async recordAuditLog(params: {
    actorId?: string;
    action: AuditAction;
    targetId: string;
    details?: Record<string, unknown>;
    ipAddress?: string;
    userAgent?: string;
  }) {
    if (!params.actorId || !this.rbacRepo) return;
    try {
      await this.rbacRepo.createAuditLog({
        actorId: params.actorId,
        action: params.action,
        targetType: AUDIT_TARGET_TYPE.PPE_SAFETY_CONFIG,
        targetId: params.targetId,
        details: params.details,
        ipAddress: params.ipAddress,
        userAgent: params.userAgent,
      });
    } catch (err: unknown) {
      console.warn(
        "[SafetyRule] Failed to record audit log:",
        (err as Error)?.message || err,
      );
    }
  }
}

export const safetyRuleRepository = new SafetyRuleRepository();
