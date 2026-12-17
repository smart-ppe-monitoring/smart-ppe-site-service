-- Migration: 20261217120000_add_restricted_area_confirmation_duration
-- Description: Bổ sung restricted_area_confirmation_duration độc lập (thời gian xác nhận vùng cấm) cho site_safety_configs & camera_safety_configs.
-- Backfill: sao chép từ helmet_confirmation_duration hiện tại để giữ nguyên hành vi đang chạy (trước đây vùng cấm dùng chung thời gian xác nhận Mũ).
-- Idempotent: chỉ backfill khi cột vừa được thêm mới, chạy lại không ghi đè giá trị đã cấu hình.

-- AlterTable: site_safety_configs
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = 'public'
      AND table_name = 'site_safety_configs'
      AND column_name = 'restricted_area_confirmation_duration'
  ) THEN
    ALTER TABLE "site_safety_configs"
      ADD COLUMN "restricted_area_confirmation_duration" DOUBLE PRECISION NOT NULL DEFAULT 2;

    UPDATE "site_safety_configs"
      SET "restricted_area_confirmation_duration" = "helmet_confirmation_duration";
  END IF;
END $$;

-- AlterTable: camera_safety_configs
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = 'public'
      AND table_name = 'camera_safety_configs'
      AND column_name = 'restricted_area_confirmation_duration'
  ) THEN
    ALTER TABLE "camera_safety_configs"
      ADD COLUMN "restricted_area_confirmation_duration" DOUBLE PRECISION;

    UPDATE "camera_safety_configs"
      SET "restricted_area_confirmation_duration" = "helmet_confirmation_duration"
      WHERE "helmet_confirmation_duration" IS NOT NULL;
  END IF;
END $$;
