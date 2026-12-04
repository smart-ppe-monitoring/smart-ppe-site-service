-- Migration: 20261204150000_add_camera_sync_outbox
-- Description: Outbox bền vững cho cascade xóa Site/Zone sang camera-service (Issue #4 Item 4)

CREATE TABLE IF NOT EXISTS "camera_sync_outbox" (
    "id" UUID NOT NULL DEFAULT uuid_generate_v7(),
    "event_type" VARCHAR(50) NOT NULL,
    "aggregate_id" UUID NOT NULL,
    "payload" JSONB NOT NULL,
    "status" VARCHAR(20) NOT NULL DEFAULT 'PENDING',
    "attempts" INTEGER NOT NULL DEFAULT 0,
    "last_error" TEXT,
    "next_attempt_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "camera_sync_outbox_pkey" PRIMARY KEY ("id")
);

CREATE INDEX IF NOT EXISTS "camera_sync_outbox_status_next_attempt_at_idx"
    ON "camera_sync_outbox"("status", "next_attempt_at");

CREATE INDEX IF NOT EXISTS "camera_sync_outbox_event_type_aggregate_id_idx"
    ON "camera_sync_outbox"("event_type", "aggregate_id");
