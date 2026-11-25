-- Migration: 20261125140000_split_helmet_and_vest_confirmation_duration
-- Description: Đổi tên confirmation_duration -> helmet_confirmation_duration (DOUBLE PRECISION) và bổ sung vest_confirmation_duration độc lập cho site_safety_configs & camera_safety_configs

-- AlterTable: site_safety_configs
DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = 'public'
      AND table_name = 'site_safety_configs'
      AND column_name = 'confirmation_duration'
  ) AND NOT EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = 'public'
      AND table_name = 'site_safety_configs'
      AND column_name = 'helmet_confirmation_duration'
  ) THEN
    ALTER TABLE "site_safety_configs"
      RENAME COLUMN "confirmation_duration" TO "helmet_confirmation_duration";
  END IF;
END $$;

ALTER TABLE "site_safety_configs"
  ALTER COLUMN "helmet_confirmation_duration" TYPE DOUBLE PRECISION USING "helmet_confirmation_duration"::double precision;

ALTER TABLE "site_safety_configs"
  ALTER COLUMN "helmet_confirmation_duration" SET DEFAULT 2;

ALTER TABLE "site_safety_configs"
  ADD COLUMN IF NOT EXISTS "vest_confirmation_duration" DOUBLE PRECISION NOT NULL DEFAULT 4;

-- AlterTable: camera_safety_configs
DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = 'public'
      AND table_name = 'camera_safety_configs'
      AND column_name = 'confirmation_duration'
  ) AND NOT EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = 'public'
      AND table_name = 'camera_safety_configs'
      AND column_name = 'helmet_confirmation_duration'
  ) THEN
    ALTER TABLE "camera_safety_configs"
      RENAME COLUMN "confirmation_duration" TO "helmet_confirmation_duration";
  END IF;
END $$;

ALTER TABLE "camera_safety_configs"
  ADD COLUMN IF NOT EXISTS "vest_confirmation_duration" DOUBLE PRECISION;
