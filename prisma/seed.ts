import "dotenv/config";
import { sitePrisma } from "../src/database/site.client";
import { DEFAULT_SEED_RULE_CATALOG } from "../src/common/constants/rule-catalog.constant";

async function seedSafetyRuleCatalog(): Promise<void> {
  if (process.env.NODE_ENV === "production" && process.env.ALLOW_PROD_SEED !== "true") {
    console.log("[Site Seed] Skipping seed in production (set ALLOW_PROD_SEED=true to run).");
    return;
  }

  for (const rule of DEFAULT_SEED_RULE_CATALOG) {
    await (sitePrisma as any).safetyRuleCatalog.upsert({
      where: { code: rule.code },
      // Giữ nguyên các chỉnh sửa của Admin nếu mã quy tắc đã tồn tại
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
  }

  console.log(
    `[Site Seed] ✅ Upserted ${DEFAULT_SEED_RULE_CATALOG.length} safety_rule_catalog entries.`,
  );
}

seedSafetyRuleCatalog()
  .catch((err) => {
    console.error("[Site Seed] ❌ Failed:", err);
    process.exit(1);
  })
  .finally(async () => {
    await sitePrisma.$disconnect();
  });
