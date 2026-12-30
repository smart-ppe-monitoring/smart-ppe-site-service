import { sitePrisma } from "../../database/site.client";
import {
  DEFAULT_SEED_RULE_CATALOG,
  SafetyRuleCatalogItem,
} from "../../common/constants/rule-catalog.constant";
import {
  CreateRuleCatalogDto,
  ListRuleCatalogQueryDto,
  UpdateRuleCatalogDto,
} from "./rule-catalog.validation";

export interface RuleCatalogRecord {
  id: string;
  code: string;
  category: string;
  displayNameVi: string;
  displayNameEn: string;
  icon: string;
  colorHex: string;
  defaultSeverity: string;
  alertTemplateVi: string;
  aiStrategyType: string;
  aiRuleMetadata: unknown;
  defaultParams: unknown;
  isArchived: boolean;
  sortOrder: number;
  createdAt: Date;
  updatedAt: Date;
}

export class RuleCatalogRepository {
  private readonly db = sitePrisma as any;

  private get table() {
    return this.db.safetyRuleCatalog;
  }

  async findAll(query?: ListRuleCatalogQueryDto): Promise<RuleCatalogRecord[]> {
    if (!this.table || typeof this.table.findMany !== "function") {
      return [];
    }
    const where: Record<string, unknown> = {};
    if (query?.category) {
      where.category = query.category;
    }
    if (!query?.includeArchived) {
      where.isArchived = false;
    }
    return this.table.findMany({
      where,
      orderBy: [{ sortOrder: "asc" }, { code: "asc" }],
    });
  }

  async findById(id: string): Promise<RuleCatalogRecord | null> {
    if (!this.table || typeof this.table.findUnique !== "function") {
      return null;
    }
    return this.table.findUnique({ where: { id } });
  }

  async findByCode(code: string): Promise<RuleCatalogRecord | null> {
    if (!this.table || typeof this.table.findUnique !== "function") {
      return null;
    }
    return this.table.findUnique({ where: { code } });
  }

  async create(data: CreateRuleCatalogDto): Promise<RuleCatalogRecord> {
    return this.table.create({
      data: {
        code: data.code,
        category: data.category,
        displayNameVi: data.displayNameVi,
        displayNameEn: data.displayNameEn,
        icon: data.icon,
        colorHex: data.colorHex,
        defaultSeverity: data.defaultSeverity,
        alertTemplateVi: data.alertTemplateVi,
        aiStrategyType: data.aiStrategyType,
        aiRuleMetadata: data.aiRuleMetadata,
        defaultParams: data.defaultParams,
        isArchived: false,
        sortOrder: data.sortOrder,
      },
    });
  }

  async update(
    id: string,
    data: UpdateRuleCatalogDto,
    mergedDefaultParams?: Record<string, unknown>,
  ): Promise<RuleCatalogRecord> {
    const updateData: Record<string, unknown> = {};
    if (data.category !== undefined) updateData.category = data.category;
    if (data.displayNameVi !== undefined) updateData.displayNameVi = data.displayNameVi;
    if (data.displayNameEn !== undefined) updateData.displayNameEn = data.displayNameEn;
    if (data.icon !== undefined) updateData.icon = data.icon;
    if (data.colorHex !== undefined) updateData.colorHex = data.colorHex;
    if (data.defaultSeverity !== undefined) updateData.defaultSeverity = data.defaultSeverity;
    if (data.alertTemplateVi !== undefined) updateData.alertTemplateVi = data.alertTemplateVi;
    if (data.aiStrategyType !== undefined) updateData.aiStrategyType = data.aiStrategyType;
    if (data.aiRuleMetadata !== undefined) updateData.aiRuleMetadata = data.aiRuleMetadata;
    if (mergedDefaultParams !== undefined) updateData.defaultParams = mergedDefaultParams;
    if (data.sortOrder !== undefined) updateData.sortOrder = data.sortOrder;

    return this.table.update({
      where: { id },
      data: updateData,
    });
  }

  async setArchived(id: string, isArchived: boolean): Promise<RuleCatalogRecord> {
    return this.table.update({
      where: { id },
      data: { isArchived },
    });
  }

  async ensureDefaultCatalogSeeded(): Promise<number> {
    if (!this.table || typeof this.table.upsert !== "function") {
      return 0;
    }
    let upserted = 0;
    for (const rule of DEFAULT_SEED_RULE_CATALOG) {
      await this.table.upsert({
        where: { code: rule.code },
        update: {},
        create: {
          code: rule.code,
          category: rule.category,
          displayNameVi: rule.displayNameVi,
          displayNameEn: rule.displayNameEn,
          icon: rule.icon,
          colorHex: rule.colorHex,
          defaultSeverity: rule.defaultSeverity,
          alertTemplateVi: rule.alertTemplateVi,
          aiStrategyType: rule.aiStrategyType,
          aiRuleMetadata: rule.aiRuleMetadata,
          defaultParams: rule.defaultParams,
          isArchived: rule.isArchived,
          sortOrder: rule.sortOrder,
        },
      });
      upserted += 1;
    }
    return upserted;
  }
}

export function mapRecordToCatalogItem(
  record: RuleCatalogRecord,
): SafetyRuleCatalogItem {
  const rawParams =
    record.defaultParams && typeof record.defaultParams === "object"
      ? (record.defaultParams as Record<string, unknown>)
      : {};
  const rawMeta =
    record.aiRuleMetadata && typeof record.aiRuleMetadata === "object"
      ? (record.aiRuleMetadata as Record<string, unknown>)
      : {};

  return {
    id: record.id,
    code: record.code,
    category: record.category as SafetyRuleCatalogItem["category"],
    displayNameVi: record.displayNameVi,
    displayNameEn: record.displayNameEn,
    icon: record.icon,
    colorHex: record.colorHex,
    defaultSeverity:
      record.defaultSeverity as SafetyRuleCatalogItem["defaultSeverity"],
    alertTemplateVi: record.alertTemplateVi,
    aiStrategyType:
      record.aiStrategyType as SafetyRuleCatalogItem["aiStrategyType"],
    aiRuleMetadata: rawMeta as SafetyRuleCatalogItem["aiRuleMetadata"],
    defaultParams: {
      enabled: typeof rawParams.enabled === "boolean" ? rawParams.enabled : true,
      confirmationSeconds:
        typeof rawParams.confirmationSeconds === "number"
          ? rawParams.confirmationSeconds
          : 2,
      cooldownSeconds:
        typeof rawParams.cooldownSeconds === "number"
          ? rawParams.cooldownSeconds
          : 30,
      minConfidence:
        typeof rawParams.minConfidence === "number"
          ? rawParams.minConfidence
          : 0.65,
      ...(typeof rawParams.graceSeconds === "number"
        ? { graceSeconds: rawParams.graceSeconds }
        : {}),
    },
    isArchived: Boolean(record.isArchived),
    sortOrder: record.sortOrder,
    createdAt:
      record.createdAt instanceof Date
        ? record.createdAt.toISOString()
        : String(record.createdAt),
    updatedAt:
      record.updatedAt instanceof Date
        ? record.updatedAt.toISOString()
        : String(record.updatedAt),
  };
}

export function getFallbackCatalogItems(
  includeArchived = false,
): SafetyRuleCatalogItem[] {
  return DEFAULT_SEED_RULE_CATALOG.filter(
    (item) => includeArchived || !item.isArchived,
  ).map((item) => ({ ...item }));
}

export const ruleCatalogRepository = new RuleCatalogRepository();
