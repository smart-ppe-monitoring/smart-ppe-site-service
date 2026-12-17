import { sitePrisma } from "../../database/site.client";
import {
  UpdateSiteSafetyConfigDto,
  UpdateCameraSafetyConfigDto,
  ResolvedRestrictedAreaDto,
} from "./safety-rule.dto";
import { DEFAULT_SAFETY_CONFIG } from "./safety-rule.constant";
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
    const helmetConfirm =
      data.helmetConfirmationDuration !== undefined
        ? data.helmetConfirmationDuration
        : data.confirmationDuration;

    return this.siteDb.siteSafetyConfig.upsert({
      where: { siteId },
      update: {
        ...(data.confidenceThreshold !== undefined && {
          confidenceThreshold: data.confidenceThreshold,
        }),
        ...(helmetConfirm !== undefined && {
          helmetConfirmationDuration: helmetConfirm,
        }),
        ...(data.vestConfirmationDuration !== undefined && {
          vestConfirmationDuration: data.vestConfirmationDuration,
        }),
        ...(data.restrictedAreaConfirmationDuration !== undefined && {
          restrictedAreaConfirmationDuration:
            data.restrictedAreaConfirmationDuration,
        }),
        ...(data.cooldownDuration !== undefined && {
          cooldownDuration: data.cooldownDuration,
        }),
        ...(data.enableNoHelmet !== undefined && {
          enableNoHelmet: data.enableNoHelmet,
        }),
        ...(data.enableNoVest !== undefined && {
          enableNoVest: data.enableNoVest,
        }),
        ...(data.enableRestrictedArea !== undefined && {
          enableRestrictedArea: data.enableRestrictedArea,
        }),
        ...(data.modelVersionId !== undefined && {
          modelVersionId: data.modelVersionId,
        }),
        updatedBy: updatedBy || undefined,
      },
      create: {
        siteId,
        confidenceThreshold:
          data.confidenceThreshold ?? DEFAULT_SAFETY_CONFIG.confidenceThreshold,
        helmetConfirmationDuration:
          helmetConfirm ?? DEFAULT_SAFETY_CONFIG.helmetConfirmationDuration,
        vestConfirmationDuration:
          data.vestConfirmationDuration ??
          DEFAULT_SAFETY_CONFIG.vestConfirmationDuration,
        // Payload cũ thiếu trường vùng cấm -> kế thừa thời gian xác nhận Mũ (giữ hành vi cũ)
        restrictedAreaConfirmationDuration:
          data.restrictedAreaConfirmationDuration ??
          helmetConfirm ??
          DEFAULT_SAFETY_CONFIG.restrictedAreaConfirmationDuration,
        cooldownDuration:
          data.cooldownDuration ?? DEFAULT_SAFETY_CONFIG.cooldownDuration,
        enableNoHelmet:
          data.enableNoHelmet ?? DEFAULT_SAFETY_CONFIG.enableNoHelmet,
        enableNoVest: data.enableNoVest ?? DEFAULT_SAFETY_CONFIG.enableNoVest,
        enableRestrictedArea:
          data.enableRestrictedArea ??
          DEFAULT_SAFETY_CONFIG.enableRestrictedArea,
        modelVersionId: data.modelVersionId ?? null,
        updatedBy: updatedBy || null,
      },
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
    const helmetConfirm =
      data.helmetConfirmationDuration !== undefined
        ? data.helmetConfirmationDuration
        : data.confirmationDuration;

    const updateData: Record<string, unknown> = {};
    if (data.confidenceThreshold !== undefined) {
      updateData.confidenceThreshold = data.confidenceThreshold;
    }
    if (helmetConfirm !== undefined) {
      updateData.helmetConfirmationDuration = helmetConfirm;
    }
    if (data.vestConfirmationDuration !== undefined) {
      updateData.vestConfirmationDuration = data.vestConfirmationDuration;
    }
    if (data.restrictedAreaConfirmationDuration !== undefined) {
      updateData.restrictedAreaConfirmationDuration =
        data.restrictedAreaConfirmationDuration;
    }
    if (data.cooldownDuration !== undefined) {
      updateData.cooldownDuration = data.cooldownDuration;
    }
    if (data.enableNoHelmet !== undefined) {
      updateData.enableNoHelmet = data.enableNoHelmet;
    }
    if (data.enableNoVest !== undefined) {
      updateData.enableNoVest = data.enableNoVest;
    }
    if (data.enableRestrictedArea !== undefined) {
      updateData.enableRestrictedArea = data.enableRestrictedArea;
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
        confidenceThreshold: data.confidenceThreshold ?? null,
        helmetConfirmationDuration: helmetConfirm ?? null,
        vestConfirmationDuration: data.vestConfirmationDuration ?? null,
        restrictedAreaConfirmationDuration:
          data.restrictedAreaConfirmationDuration ?? null,
        cooldownDuration: data.cooldownDuration ?? null,
        enableNoHelmet: data.enableNoHelmet ?? null,
        enableNoVest: data.enableNoVest ?? null,
        enableRestrictedArea: data.enableRestrictedArea ?? null,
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
