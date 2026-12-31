import {
  sitePrisma,
  DEFAULT_SITE_TRANSACTION_OPTIONS,
  SitePrismaClient,
} from "../../database/site.client";
import {
  calculatePaginationSkip,
  formatPaginationMeta,
} from "../../common/helpers/pagination.helper";
import { attachTraceIdToPayload } from "../../common/helpers/trace-context.helper";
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
  PaginatedResultDto,
} from "./site.dto";
import {
  SITE_STATUS,
  DEFAULT_SAFETY_CONFIG,
} from "../../common/constants/site.constant";
import { AppError } from "../../common/errors/app-error";
import { ERROR_CODE } from "../../common/errors/error-code";
import {
  CAMERA_SYNC_EVENT,
  CAMERA_SYNC_STATUS,
  CameraSyncEventType,
  CameraSyncOutboxRow,
  CameraSyncOutboxStore,
  INITIAL_CAMERA_SYNC_GRACE_MS,
} from "./camera-sync.outbox";

export class SiteRepository implements CameraSyncOutboxStore {
  private readonly db: SitePrismaClient;

  constructor(dbClient?: SitePrismaClient) {
    this.db = dbClient || sitePrisma;
  }

  // ── Site Operations ────────────────────────────────────────────────────────
  private formatSafetyConfigRecord(config: any) {
    if (!config) return config;
    const helmetDuration =
      config.helmetConfirmationDuration !== undefined &&
      config.helmetConfirmationDuration !== null
        ? Number(config.helmetConfirmationDuration)
        : config.confirmationDuration !== undefined &&
            config.confirmationDuration !== null
          ? Number(config.confirmationDuration)
          : DEFAULT_SAFETY_CONFIG.helmetConfirmationDuration;
    const vestDuration =
      config.vestConfirmationDuration !== undefined &&
      config.vestConfirmationDuration !== null
        ? Number(config.vestConfirmationDuration)
        : DEFAULT_SAFETY_CONFIG.vestConfirmationDuration;
    // Thiếu trường vùng cấm (bản ghi cũ) -> fallback theo thời gian xác nhận Mũ đang hiệu lực
    const restrictedAreaDuration =
      config.restrictedAreaConfirmationDuration !== undefined &&
      config.restrictedAreaConfirmationDuration !== null
        ? Number(config.restrictedAreaConfirmationDuration)
        : helmetDuration;

    return {
      ...config,
      confidenceThreshold:
        config.confidenceThreshold !== undefined &&
        config.confidenceThreshold !== null
          ? Number(config.confidenceThreshold)
          : config.confidenceThreshold,
      helmetConfirmationDuration: helmetDuration,
      confirmationDuration: helmetDuration,
      vestConfirmationDuration: vestDuration,
      restrictedAreaConfirmationDuration: restrictedAreaDuration,
    };
  }

  private formatSiteRecord(site: any) {
    if (!site) return site;
    return {
      ...site,
      ...(Array.isArray(site.safetyConfigs) && {
        safetyConfigs: site.safetyConfigs.map((cfg: any) =>
          this.formatSafetyConfigRecord(cfg),
        ),
      }),
      zoneCount: site._count?.zones ?? (Array.isArray(site.zones) ? site.zones.length : 0),
      restrictedAreaCount:
        site._count?.restrictedAreas ??
        (Array.isArray(site.restrictedAreas) ? site.restrictedAreas.length : 0),
    };
  }

  async createSite(data: CreateSiteDto) {
    const startDate = data.startDate ? new Date(data.startDate) : undefined;
    const endDate = data.endDate ? new Date(data.endDate) : undefined;

    let contactPerson = data.contactPerson;
    let contactPhone = data.contactPhone;
    if (Array.isArray(data.contactOfficers) && data.contactOfficers.length > 0) {
      const first = data.contactOfficers[0];
      if (!contactPerson && first?.name) {
        contactPerson = first.name;
      }
      if (!contactPhone) {
        if (Array.isArray(first?.phones) && first.phones.length > 0) {
          contactPhone = first.phones[0];
        } else if (first?.phone) {
          contactPhone = first.phone;
        }
      }
    }

    try {
      return await this.db.$transaction(
        async (tx: any) => {
          const site = await tx.site.create({
            data: {
              name: data.name,
              code: data.code.toUpperCase(),
              address: data.address,
              description: data.description,
              contactPerson: contactPerson || null,
              contactPhone: contactPhone || null,
              contactOfficers:
                data.contactOfficers !== undefined
                  ? (data.contactOfficers as any)
                  : [],
              status: data.status || SITE_STATUS.ACTIVE,
              startDate,
              endDate,
            },
          });

          // Tự động khởi tạo SiteSafetyConfig mặc định cho công trường mới
          await tx.siteSafetyConfig.create({
            data: {
              siteId: site.id,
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
            },
          });

          const created = await tx.site.findUnique({
            where: { id: site.id },
            include: {
              safetyConfigs: true,
              _count: {
                select: {
                  zones: true,
                  restrictedAreas: true,
                },
              },
            },
          });
          return this.formatSiteRecord(created);
        },
        DEFAULT_SITE_TRANSACTION_OPTIONS,
      );
    } catch (err: any) {
      // SEC-24: Handle concurrent race collisions and Prisma P2002 unique constraint violations
      if (err.code === "P2002" || (err?.name === "PrismaClientKnownRequestError" && err?.code === "P2002")) {
        throw new AppError(
          `Công trường với mã '${data.code.toUpperCase()}' đã tồn tại trong hệ thống`,
          409,
          ERROR_CODE.DUPLICATE_ENTRY,
        );
      }
      throw err;
    }
  }

  async findSiteById(
    id: string,
    options: {
      includeZones?: boolean;
      includeSafetyConfigs?: boolean;
      zonesLimit?: number;
    } = {},
  ) {
    const {
      includeZones = false,
      includeSafetyConfigs = false,
      zonesLimit = 100,
    } = options;
    const site = await (this.db as any).site.findUnique({
      where: { id },
      include: {
        ...(includeSafetyConfigs ? { safetyConfigs: true } : {}),
        ...(includeZones
          ? {
              zones: {
                orderBy: { code: "asc" },
                take: zonesLimit,
              },
            }
          : {}),
        _count: {
          select: {
            zones: true,
            restrictedAreas: true,
          },
        },
      },
    });
    return site ? this.formatSiteRecord(site) : null;
  }

  async findSiteByCode(code: string) {
    const site = await (this.db as any).site.findUnique({
      where: { code: code.toUpperCase() },
    });
    return site ? this.formatSiteRecord(site) : null;
  }

  async findAllSites(query: SiteQueryDto): Promise<PaginatedResultDto<any>> {
    const page = Number(query.page) || 1;
    const limit = Number(query.limit) || 20;
    const { skip, take, page: safePage, limit: safeLimit } =
      calculatePaginationSkip(page, limit);

    const where: any = {};
    if (query.status) {
      where.status = query.status;
    }
    if ((query as any).siteIds && Array.isArray((query as any).siteIds)) {
      where.id = { in: (query as any).siteIds };
    }
    if (query.search?.trim()) {
      const search = query.search.trim();
      where.OR = [
        { name: { contains: search, mode: "insensitive" } },
        { code: { contains: search, mode: "insensitive" } },
        { address: { contains: search, mode: "insensitive" } },
      ];
    }

    const orderBy = query.sortBy
      ? { [query.sortBy]: query.sortOrder || "desc" }
      : { createdAt: "desc" };

    const [total, data] = await Promise.all([
      (this.db as any).site.count({ where }),
      (this.db as any).site.findMany({
        where,
        skip,
        take,
        orderBy,
        include: {
          safetyConfigs: true,
          _count: {
            select: {
              zones: true,
              restrictedAreas: true,
            },
          },
        },
      }),
    ]);

    return {
      data: data.map((item: any) => this.formatSiteRecord(item)),
      meta: formatPaginationMeta(safePage, safeLimit, total),
    };
  }

  async updateSite(id: string, data: UpdateSiteDto) {
    const updateData: any = { ...data };
    if (data.code) {
      updateData.code = data.code.toUpperCase();
    }
    if (data.startDate !== undefined) {
      updateData.startDate = data.startDate ? new Date(data.startDate) : null;
    }
    if (data.endDate !== undefined) {
      updateData.endDate = data.endDate ? new Date(data.endDate) : null;
    }
    if (Array.isArray(data.contactOfficers) && data.contactOfficers.length > 0) {
      const first = data.contactOfficers[0];
      if (updateData.contactPerson === undefined && first?.name) {
        updateData.contactPerson = first.name;
      }
      if (updateData.contactPhone === undefined) {
        if (Array.isArray(first?.phones) && first.phones.length > 0) {
          updateData.contactPhone = first.phones[0];
        } else if (first?.phone) {
          updateData.contactPhone = first.phone;
        }
      }
    }

    try {
      const updated = await (this.db as any).site.update({
        where: { id },
        data: updateData,
        include: {
          safetyConfigs: true,
          _count: {
            select: {
              zones: true,
              restrictedAreas: true,
            },
          },
        },
      });
      return this.formatSiteRecord(updated);
    } catch (err: any) {
      if (err.code === "P2002" || (err?.name === "PrismaClientKnownRequestError" && err?.code === "P2002")) {
        throw new AppError(
          `Mã công trường '${data.code?.toUpperCase() || ""}' đã được sử dụng bởi công trường khác`,
          409,
          ERROR_CODE.DUPLICATE_ENTRY,
        );
      }
      throw err;
    }
  }

  /**
   * Xóa bản ghi kèm ghi sự kiện camera_sync_outbox trong cùng transaction (Issue #4 Item 4).
   */
  private async deleteWithCameraSync(
    deleteOp: unknown,
    eventType: CameraSyncEventType,
    aggregateId: string,
    payload?: Record<string, unknown>,
  ) {
    if (!payload) return deleteOp;
    const [deleted] = await (this.db as any).$transaction([
      deleteOp,
      (this.db as any).cameraSyncOutbox.create({
        data: {
          eventType,
          aggregateId,
          payload: attachTraceIdToPayload(payload),
          nextAttemptAt: new Date(Date.now() + INITIAL_CAMERA_SYNC_GRACE_MS),
        },
      }),
    ]);
    return deleted;
  }

  async deleteSite(id: string, cameraSyncPayload?: Record<string, unknown>) {
    return this.deleteWithCameraSync(
      (this.db as any).site.delete({ where: { id } }),
      CAMERA_SYNC_EVENT.SITE_DELETED,
      id,
      cameraSyncPayload,
    );
  }

  async archiveSite(id: string) {
    const archived = await (this.db as any).site.update({
      where: { id },
      data: { status: SITE_STATUS.ARCHIVED },
      include: {
        safetyConfigs: true,
        _count: {
          select: {
            zones: true,
            restrictedAreas: true,
          },
        },
      },
    });
    return this.formatSiteRecord(archived);
  }

  // ── Zone Operations ────────────────────────────────────────────────────────
  async createZone(data: CreateZoneDto) {
    try {
      return await (this.db as any).zone.create({
        data: {
          siteId: data.siteId,
          name: data.name,
          code: data.code.toUpperCase(),
          description: data.description,
          status: data.status,
        },
        include: {
          site: {
            select: { id: true, name: true, code: true },
          },
        },
      });
    } catch (err: any) {
      if (err.code === "P2002" || (err?.name === "PrismaClientKnownRequestError" && err?.code === "P2002")) {
        throw new AppError(
          `Phân khu với mã '${data.code.toUpperCase()}' đã tồn tại trong công trường này`,
          409,
          ERROR_CODE.DUPLICATE_ENTRY,
        );
      }
      throw err;
    }
  }

  async findZoneById(id: string) {
    return (this.db as any).zone.findUnique({
      where: { id },
      include: {
        site: {
          select: { id: true, name: true, code: true, status: true },
        },
        restrictedAreas: true,
      },
    });
  }

  async findZoneByCode(siteId: string, code: string) {
    return (this.db as any).zone.findUnique({
      where: {
        siteId_code: {
          siteId,
          code: code.toUpperCase(),
        },
      },
    });
  }

  async findAllZones(query: ZoneQueryDto): Promise<PaginatedResultDto<any>> {
    const page = Number(query.page) || 1;
    const limit = Number(query.limit) || 20;
    const { skip, take, page: safePage, limit: safeLimit } =
      calculatePaginationSkip(page, limit);

    const where: any = {};
    if (query.siteId) {
      where.siteId = query.siteId;
    }
    if ((query as any).siteIds && Array.isArray((query as any).siteIds)) {
      where.siteId = { in: (query as any).siteIds };
    }
    if (query.status) {
      where.status = query.status;
    }
    if (query.search?.trim()) {
      const search = query.search.trim();
      where.OR = [
        { name: { contains: search, mode: "insensitive" } },
        { code: { contains: search, mode: "insensitive" } },
      ];
    }

    const orderBy = query.sortBy
      ? { [query.sortBy]: query.sortOrder || "desc" }
      : { createdAt: "desc" };

    const [total, data] = await Promise.all([
      (this.db as any).zone.count({ where }),
      (this.db as any).zone.findMany({
        where,
        skip,
        take,
        orderBy,
        include: {
          site: {
            select: { id: true, name: true, code: true },
          },
        },
      }),
    ]);

    return {
      data,
      meta: formatPaginationMeta(safePage, safeLimit, total),
    };
  }

  async updateZone(id: string, data: UpdateZoneDto) {
    const updateData: any = { ...data };
    if (data.code) {
      updateData.code = data.code.toUpperCase();
    }

    try {
      return await (this.db as any).zone.update({
        where: { id },
        data: updateData,
        include: {
          site: {
            select: { id: true, name: true, code: true },
          },
        },
      });
    } catch (err: any) {
      if (err.code === "P2002" || (err?.name === "PrismaClientKnownRequestError" && err?.code === "P2002")) {
        throw new AppError(
          `Mã phân khu '${data.code?.toUpperCase() || ""}' đã được sử dụng trong công trường này`,
          409,
          ERROR_CODE.DUPLICATE_ENTRY,
        );
      }
      throw err;
    }
  }

  async deleteZone(id: string, cameraSyncPayload?: Record<string, unknown>) {
    const hasRestrictedAreaModel =
      typeof (this.db as any).restrictedArea?.deleteMany === "function";
    if (!cameraSyncPayload) {
      if (hasRestrictedAreaModel && typeof (this.db as any).$transaction === "function") {
        const [, deleted] = await (this.db as any).$transaction([
          (this.db as any).restrictedArea.deleteMany({ where: { zoneId: id } }),
          (this.db as any).zone.delete({ where: { id } }),
        ]);
        return deleted;
      }
      return (this.db as any).zone.delete({ where: { id } });
    }

    const txOps: unknown[] = [];
    if (hasRestrictedAreaModel) {
      txOps.push((this.db as any).restrictedArea.deleteMany({ where: { zoneId: id } }));
    }
    const zoneDeleteIdx = txOps.length;
    txOps.push((this.db as any).zone.delete({ where: { id } }));
    txOps.push(
      (this.db as any).cameraSyncOutbox.create({
        data: {
          eventType: CAMERA_SYNC_EVENT.ZONE_DELETED,
          aggregateId: id,
          payload: attachTraceIdToPayload(cameraSyncPayload),
          nextAttemptAt: new Date(Date.now() + INITIAL_CAMERA_SYNC_GRACE_MS),
        },
      }),
    );
    const results = await (this.db as any).$transaction(txOps);
    return results[zoneDeleteIdx];
  }

  async deleteCameraSafetyConfigsByCameraIds(cameraIds: string[]): Promise<number> {
    if (!Array.isArray(cameraIds) || cameraIds.length === 0) return 0;
    const fn = (this.db as any).cameraSafetyConfig?.deleteMany;
    if (typeof fn !== "function") return 0;
    const res = await fn.call((this.db as any).cameraSafetyConfig, {
      where: { cameraId: { in: cameraIds } },
    });
    return Number(res?.count ?? 0);
  }

  // ── Camera Sync Outbox ─────────────────────────────────────────────────────
  async markCameraSyncDelivered(eventType: CameraSyncEventType, aggregateId: string) {
    return (this.db as any).cameraSyncOutbox.updateMany({
      where: { eventType, aggregateId, status: CAMERA_SYNC_STATUS.PENDING },
      data: { status: CAMERA_SYNC_STATUS.DELIVERED, lastError: null },
    });
  }

  async findDueCameraSyncEvents(limit: number, now: Date): Promise<CameraSyncOutboxRow[]> {
    const db = this.db as any;
    if (typeof db.$queryRaw === "function") {
      return db.$queryRaw`
        UPDATE camera_sync_outbox
        SET next_attempt_at = NOW() + INTERVAL '5 minutes', updated_at = NOW()
        WHERE id IN (
          SELECT id FROM camera_sync_outbox
          WHERE status = ${CAMERA_SYNC_STATUS.PENDING}
            AND next_attempt_at <= ${now}
          ORDER BY created_at ASC
          LIMIT ${limit}
          FOR UPDATE SKIP LOCKED
        )
        RETURNING
          id,
          event_type AS "eventType",
          aggregate_id AS "aggregateId",
          payload,
          attempts
      `;
    }

    return db.cameraSyncOutbox.findMany({
      where: { status: CAMERA_SYNC_STATUS.PENDING, nextAttemptAt: { lte: now } },
      orderBy: { createdAt: "asc" },
      take: limit,
    });
  }

  async updateCameraSyncEvent(
    id: string,
    data: { status: string; attempts?: number; nextAttemptAt?: Date; lastError?: string | null },
  ) {
    return (this.db as any).cameraSyncOutbox.updateMany({
      where: { id, status: CAMERA_SYNC_STATUS.PENDING },
      data,
    });
  }

  // ── Safety Config Operations ───────────────────────────────────────────────
  async findSafetyConfigBySiteId(siteId: string) {
    const config = await (this.db as any).siteSafetyConfig.findUnique({
      where: { siteId },
    });
    return this.formatSafetyConfigRecord(config);
  }

  async upsertSafetyConfig(
    siteId: string,
    data: UpdateSiteSafetyConfigDto,
    updatedBy?: string,
  ) {
    const helmetConfirm =
      data.helmetConfirmationDuration !== undefined
        ? data.helmetConfirmationDuration
        : data.confirmationDuration;
    const {
      confirmationDuration: _legacyConfirm,
      helmetConfirmationDuration: _helmetConfirm,
      ...restData
    } = data;

    const result = await (this.db as any).siteSafetyConfig.upsert({
      where: { siteId },
      update: {
        ...restData,
        ...(helmetConfirm !== undefined && {
          helmetConfirmationDuration: helmetConfirm,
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
        modelVersionId:
          data.modelVersionId !== undefined ? data.modelVersionId : null,
        updatedBy,
      },
    });
    return this.formatSafetyConfigRecord(result);
  }

  // ── Restricted Area Operations ─────────────────────────────────────────────
  async createRestrictedArea(data: CreateRestrictedAreaDto) {
    return (this.db as any).restrictedArea.create({
      data: {
        siteId: data.siteId,
        zoneId: data.zoneId,
        name: data.name,
        description: data.description,
        boundary: data.boundary as any,
        status: data.status,
      },
      include: {
        site: {
          select: { id: true, name: true, code: true },
        },
        zone: {
          select: { id: true, name: true, code: true },
        },
      },
    });
  }

  async findRestrictedAreaById(id: string) {
    return (this.db as any).restrictedArea.findUnique({
      where: { id },
      include: {
        site: {
          select: { id: true, name: true, code: true, status: true },
        },
        zone: {
          select: { id: true, name: true, code: true },
        },
      },
    });
  }

  async findAllRestrictedAreas(
    query: RestrictedAreaQueryDto,
  ): Promise<PaginatedResultDto<any>> {
    const page = Number(query.page) || 1;
    const limit = Number(query.limit) || 20;
    const { skip, take, page: safePage, limit: safeLimit } =
      calculatePaginationSkip(page, limit);

    const where: any = {};
    if (query.siteId) {
      where.siteId = query.siteId;
    }
    if ((query as any).siteIds && Array.isArray((query as any).siteIds)) {
      where.siteId = { in: (query as any).siteIds };
    }
    if (query.zoneId) {
      where.zoneId = query.zoneId;
    }
    if (query.status) {
      where.status = query.status;
    }
    if (query.search?.trim()) {
      // Omit unindexed @db.Text description to prevent sequential table scans; pass literal search term without SQL wildcard double-escaping
      const search = query.search.trim();
      where.OR = [
        { name: { contains: search, mode: "insensitive" } },
      ];
    }

    const orderBy = query.sortBy
      ? { [query.sortBy]: query.sortOrder || "desc" }
      : { createdAt: "desc" };

    const [total, data] = await Promise.all([
      (this.db as any).restrictedArea.count({ where }),
      (this.db as any).restrictedArea.findMany({
        where,
        skip,
        take,
        orderBy,
        include: {
          site: {
            select: { id: true, name: true, code: true },
          },
          zone: {
            select: { id: true, name: true, code: true },
          },
        },
      }),
    ]);

    return {
      data,
      meta: formatPaginationMeta(safePage, safeLimit, total),
    };
  }

  async updateRestrictedArea(id: string, data: UpdateRestrictedAreaDto) {
    const updateData: any = { ...data };
    if (data.boundary) {
      updateData.boundary = data.boundary as any;
    }

    return (this.db as any).restrictedArea.update({
      where: { id },
      data: updateData,
      include: {
        site: {
          select: { id: true, name: true, code: true },
        },
        zone: {
          select: { id: true, name: true, code: true },
        },
      },
    });
  }

  async deleteRestrictedArea(id: string) {
    return this.db.restrictedArea.delete({
      where: { id },
    });
  }

  async findExistingSiteIds(siteIds: string[]): Promise<string[]> {
    const uniqueIds = Array.from(new Set(siteIds.filter(Boolean)));
    if (uniqueIds.length === 0) return [];
    const rows = await this.db.site.findMany({
      where: { id: { in: uniqueIds } },
      select: { id: true },
    });
    return rows.map((row) => row.id);
  }

  async findActiveSiteCatalog(): Promise<
    Array<{ id: string; code: string; name: string }>
  > {
    return this.db.site.findMany({
      where: { status: { not: "ARCHIVED" } },
      select: { id: true, code: true, name: true },
      orderBy: { createdAt: "asc" },
      take: 500,
    });
  }

  async checkDatabaseHealth(): Promise<boolean> {
    try {
      await this.db.$queryRaw`SELECT 1`;
      return true;
    } catch {
      return false;
    }
  }
}

export const siteRepository = new SiteRepository();
