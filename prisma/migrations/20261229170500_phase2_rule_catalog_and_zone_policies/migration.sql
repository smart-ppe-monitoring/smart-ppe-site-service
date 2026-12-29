-- Phase 2: Dynamic Safety Rule Catalog, ZoneSafetyConfig, and ruleConfigs[] backfill

-- 1. CreateEnum RuleCategory
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'RuleCategory') THEN
    CREATE TYPE "RuleCategory" AS ENUM ('PPE', 'ZONE', 'HAZARD', 'BEHAVIOR');
  END IF;
END $$;

-- 2. CreateTable safety_rule_catalog
CREATE TABLE IF NOT EXISTS "safety_rule_catalog" (
  "id" UUID NOT NULL DEFAULT uuid_generate_v7(),
  "code" VARCHAR(64) NOT NULL,
  "category" "RuleCategory" NOT NULL,
  "display_name_vi" VARCHAR(120) NOT NULL,
  "display_name_en" VARCHAR(120) NOT NULL,
  "icon" VARCHAR(64) NOT NULL,
  "color_hex" VARCHAR(16) NOT NULL,
  "default_severity" VARCHAR(20) NOT NULL,
  "alert_template_vi" TEXT NOT NULL,
  "ai_strategy_type" VARCHAR(40) NOT NULL,
  "ai_rule_metadata" JSONB NOT NULL DEFAULT '{}'::jsonb,
  "default_params" JSONB NOT NULL DEFAULT '{}'::jsonb,
  "is_archived" BOOLEAN NOT NULL DEFAULT false,
  "sort_order" INTEGER NOT NULL DEFAULT 0,
  "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "safety_rule_catalog_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX IF NOT EXISTS "safety_rule_catalog_code_key" ON "safety_rule_catalog"("code");
CREATE INDEX IF NOT EXISTS "safety_rule_catalog_category_is_archived_idx" ON "safety_rule_catalog"("category", "is_archived");

-- 3. CreateTable zone_safety_configs
CREATE TABLE IF NOT EXISTS "zone_safety_configs" (
  "id" UUID NOT NULL DEFAULT uuid_generate_v7(),
  "zone_id" UUID NOT NULL,
  "rule_configs" JSONB NOT NULL DEFAULT '[]'::jsonb,
  "model_version_id" VARCHAR(100),
  "config_version" INTEGER NOT NULL DEFAULT 1,
  "updated_by" UUID,
  "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "zone_safety_configs_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX IF NOT EXISTS "zone_safety_configs_zone_id_key" ON "zone_safety_configs"("zone_id");

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'zone_safety_configs_zone_id_fkey'
  ) THEN
    ALTER TABLE "zone_safety_configs"
      ADD CONSTRAINT "zone_safety_configs_zone_id_fkey"
      FOREIGN KEY ("zone_id") REFERENCES "zones"("id") ON DELETE CASCADE ON UPDATE CASCADE;
  END IF;
END $$;

-- 4. AlterTable site_safety_configs & camera_safety_configs
ALTER TABLE "site_safety_configs"
  ADD COLUMN IF NOT EXISTS "rule_configs" JSONB NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS "config_version" INTEGER NOT NULL DEFAULT 1;

ALTER TABLE "camera_safety_configs"
  ADD COLUMN IF NOT EXISTS "rule_configs" JSONB NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS "config_version" INTEGER NOT NULL DEFAULT 1;

-- 5. Backfill rule_configs from legacy flat columns on existing site_safety_configs
UPDATE "site_safety_configs"
SET "rule_configs" = jsonb_build_array(
  jsonb_build_object(
    'code', 'NO_HELMET',
    'enabled', "enable_no_helmet",
    'confirmationSeconds', "helmet_confirmation_duration",
    'cooldownSeconds', "cooldown_duration",
    'minConfidence', ("confidence_threshold")::double precision,
    'schedules', '[]'::jsonb,
    'extraParams', '{}'::jsonb
  ),
  jsonb_build_object(
    'code', 'NO_VEST',
    'enabled', "enable_no_vest",
    'confirmationSeconds', "vest_confirmation_duration",
    'cooldownSeconds', "cooldown_duration",
    'minConfidence', ("confidence_threshold")::double precision,
    'schedules', '[]'::jsonb,
    'extraParams', '{}'::jsonb
  ),
  jsonb_build_object(
    'code', 'RESTRICTED_AREA',
    'enabled', "enable_restricted_area",
    'confirmationSeconds', "restricted_area_confirmation_duration",
    'cooldownSeconds', "cooldown_duration",
    'minConfidence', ("confidence_threshold")::double precision,
    'schedules', '[]'::jsonb,
    'extraParams', '{}'::jsonb
  )
)
WHERE "rule_configs" = '[]'::jsonb;

-- 6. Backfill rule_configs from legacy flat columns on existing camera_safety_configs
UPDATE "camera_safety_configs"
SET "rule_configs" = (
  SELECT COALESCE(jsonb_agg(item), '[]'::jsonb)
  FROM (
    SELECT CASE
      WHEN "enable_no_helmet" IS NOT NULL OR "helmet_confirmation_duration" IS NOT NULL OR "confidence_threshold" IS NOT NULL OR "cooldown_duration" IS NOT NULL
      THEN jsonb_strip_nulls(jsonb_build_object(
        'code', 'NO_HELMET',
        'enabled', "enable_no_helmet",
        'confirmationSeconds', "helmet_confirmation_duration",
        'cooldownSeconds', "cooldown_duration",
        'minConfidence', CASE WHEN "confidence_threshold" IS NOT NULL THEN ("confidence_threshold")::double precision ELSE NULL END
      ))
    END AS item
    UNION ALL
    SELECT CASE
      WHEN "enable_no_vest" IS NOT NULL OR "vest_confirmation_duration" IS NOT NULL OR "confidence_threshold" IS NOT NULL OR "cooldown_duration" IS NOT NULL
      THEN jsonb_strip_nulls(jsonb_build_object(
        'code', 'NO_VEST',
        'enabled', "enable_no_vest",
        'confirmationSeconds', "vest_confirmation_duration",
        'cooldownSeconds', "cooldown_duration",
        'minConfidence', CASE WHEN "confidence_threshold" IS NOT NULL THEN ("confidence_threshold")::double precision ELSE NULL END
      ))
    END AS item
    UNION ALL
    SELECT CASE
      WHEN "enable_restricted_area" IS NOT NULL OR "restricted_area_confirmation_duration" IS NOT NULL OR "confidence_threshold" IS NOT NULL OR "cooldown_duration" IS NOT NULL
      THEN jsonb_strip_nulls(jsonb_build_object(
        'code', 'RESTRICTED_AREA',
        'enabled', "enable_restricted_area",
        'confirmationSeconds', "restricted_area_confirmation_duration",
        'cooldownSeconds', "cooldown_duration",
        'minConfidence', CASE WHEN "confidence_threshold" IS NOT NULL THEN ("confidence_threshold")::double precision ELSE NULL END
      ))
    END AS item
  ) s
  WHERE s.item IS NOT NULL
)
WHERE "rule_configs" = '[]'::jsonb;
