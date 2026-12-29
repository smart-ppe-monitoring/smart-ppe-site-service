import { AppError } from "../../common/errors/app-error";
import { ERROR_CODE } from "../../common/errors/error-code";
import {
  RULE_CATALOG_REDIS_CHANNELS,
  SafetyRuleCatalogItem,
} from "../../common/constants/rule-catalog.constant";
import { getSharedRateLimitRedisClient } from "../../middlewares/rate-limit.middleware";
import {
  getFallbackCatalogItems,
  mapRecordToCatalogItem,
  RuleCatalogRepository,
  ruleCatalogRepository,
} from "./rule-catalog.repository";
import {
  CreateRuleCatalogDto,
  ListRuleCatalogQueryDto,
  UpdateRuleCatalogDto,
} from "./rule-catalog.validation";
import { safetyRuleCacheService } from "./safety-rule-cache.service";

const CATALOG_CACHE_TTL_MS = 60_000;

export class RuleCatalogService {
  private readonly repository: RuleCatalogRepository;
  private cachedAll: { items: SafetyRuleCatalogItem[]; expiresAt: number } | null = null;
  private readonly publisherOverride?: () => any;

  constructor(repository?: RuleCatalogRepository, publisherOverride?: () => any) {
    this.repository = repository || ruleCatalogRepository;
    this.publisherOverride = publisherOverride;
  }

  public clearCache(): void {
    this.cachedAll = null;
  }

  private publishCatalogUpdated(action: string, code: string): void {
    try {
      const pub = this.publisherOverride
        ? this.publisherOverride()
        : getSharedRateLimitRedisClient();
      if (pub && typeof pub.publish === "function") {
        void pub
          .publish(
            RULE_CATALOG_REDIS_CHANNELS.CATALOG_UPDATED,
            JSON.stringify({
              action,
              code,
              updatedAt: new Date().toISOString(),
            }),
          )
          .catch(() => {});
      }
    } catch {
      // Redis optional: gracefully degrade if pub/sub unavailable
    }
  }

  async listAllCached(forceRefresh = false): Promise<SafetyRuleCatalogItem[]> {
    if (!forceRefresh && this.cachedAll && Date.now() < this.cachedAll.expiresAt) {
      return this.cachedAll.items;
    }

    try {
      const records = await this.repository.findAll({ includeArchived: true });
      const items =
        records.length > 0
          ? records.map(mapRecordToCatalogItem)
          : getFallbackCatalogItems(true);
      this.cachedAll = {
        items,
        expiresAt: Date.now() + CATALOG_CACHE_TTL_MS,
      };
      return items;
    } catch {
      const fallback = this.cachedAll?.items ?? getFallbackCatalogItems(true);
      this.cachedAll = {
        items: fallback,
        expiresAt: Date.now() + 15_000,
      };
      return fallback;
    }
  }

  async listCatalog(
    query?: ListRuleCatalogQueryDto,
  ): Promise<SafetyRuleCatalogItem[]> {
    const items = await this.listAllCached();
    return items.filter((item) => {
      if (!query?.includeArchived && item.isArchived) return false;
      if (query?.category && item.category !== query.category) return false;
      return true;
    });
  }

  async createRule(data: CreateRuleCatalogDto): Promise<SafetyRuleCatalogItem> {
    const existing = await this.repository.findByCode(data.code);
    if (existing) {
      throw new AppError(
        `Mã quy tắc '${data.code}' đã tồn tại trong danh mục`,
        409,
        ERROR_CODE.DUPLICATE_ENTRY,
      );
    }

    const created = await this.repository.create(data);
    this.clearCache();
    safetyRuleCacheService.clear();
    this.publishCatalogUpdated("CREATED", created.code);
    return mapRecordToCatalogItem(created);
  }

  async updateRule(
    id: string,
    data: UpdateRuleCatalogDto,
  ): Promise<SafetyRuleCatalogItem> {
    const existing = await this.repository.findById(id);
    if (!existing) {
      throw new AppError(
        "Không tìm thấy quy tắc trong danh mục",
        404,
        ERROR_CODE.NOT_FOUND,
      );
    }

    let mergedDefaultParams: Record<string, unknown> | undefined;
    if (data.defaultParams) {
      const currentParams =
        existing.defaultParams && typeof existing.defaultParams === "object"
          ? (existing.defaultParams as Record<string, unknown>)
          : {};
      mergedDefaultParams = { ...currentParams, ...data.defaultParams };
    }

    const updated = await this.repository.update(id, data, mergedDefaultParams);
    this.clearCache();
    safetyRuleCacheService.clear();
    this.publishCatalogUpdated("UPDATED", updated.code);
    return mapRecordToCatalogItem(updated);
  }

  async setArchived(
    id: string,
    isArchived: boolean,
  ): Promise<SafetyRuleCatalogItem> {
    const existing = await this.repository.findById(id);
    if (!existing) {
      throw new AppError(
        "Không tìm thấy quy tắc trong danh mục",
        404,
        ERROR_CODE.NOT_FOUND,
      );
    }

    const updated = await this.repository.setArchived(id, isArchived);
    this.clearCache();
    safetyRuleCacheService.clear();
    this.publishCatalogUpdated(isArchived ? "ARCHIVED" : "RESTORED", updated.code);
    return mapRecordToCatalogItem(updated);
  }
}

export const ruleCatalogService = new RuleCatalogService();
