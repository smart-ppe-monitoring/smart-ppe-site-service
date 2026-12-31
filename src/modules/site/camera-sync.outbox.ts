import {
  CameraServiceClient,
  cameraServiceClient,
} from "../../clients/camera.client";
import {
  extractTraceIdFromPayload,
  runWithTraceContext,
} from "../../common/helpers/trace-context.helper";

export const CAMERA_SYNC_EVENT = {
  SITE_DELETED: "SITE_DELETED",
  ZONE_DELETED: "ZONE_DELETED",
} as const;

export type CameraSyncEventType =
  (typeof CAMERA_SYNC_EVENT)[keyof typeof CAMERA_SYNC_EVENT];

export const CAMERA_SYNC_STATUS = {
  PENDING: "PENDING",
  DELIVERED: "DELIVERED",
  FAILED: "FAILED",
} as const;

export interface CameraSyncOutboxRow {
  id: string;
  eventType: string;
  aggregateId: string;
  payload: unknown;
  attempts: number;
}

export interface CameraSyncOutboxStore {
  findDueCameraSyncEvents(limit: number, now: Date): Promise<CameraSyncOutboxRow[]>;
  updateCameraSyncEvent(
    id: string,
    data: {
      status: string;
      attempts?: number;
      nextAttemptAt?: Date;
      lastError?: string | null;
    },
  ): Promise<unknown>;
}

export interface CameraSyncRelayOptions {
  batchSize: number;
  maxAttempts: number;
  baseDelayMs: number;
}

export const INITIAL_CAMERA_SYNC_GRACE_MS = 30_000;

const DEFAULT_RELAY_OPTIONS: CameraSyncRelayOptions = {
  batchSize: 20,
  maxAttempts: 10,
  baseDelayMs: INITIAL_CAMERA_SYNC_GRACE_MS,
};
const MAX_BACKOFF_MS = 60 * 60 * 1000;

/**
 * Relay bền vững cho cascade xóa Site/Zone sang camera-service.
 * Sự kiện được ghi vào `camera_sync_outbox` cùng transaction với lệnh xóa; relay định kỳ gửi lại
 * các bản ghi PENDING đến khi camera-service xác nhận (endpoint phía camera idempotent).
 */
export class CameraSyncOutboxRelay {
  private timer: NodeJS.Timeout | null = null;
  private running = false;
  private activeRelayPromise: Promise<unknown> | null = null;
  private readonly options: CameraSyncRelayOptions;

  constructor(
    private readonly store: CameraSyncOutboxStore,
    private readonly cameraClient: Pick<
      CameraServiceClient,
      "notifySiteDeleted" | "notifyZoneDeleted"
    > = cameraServiceClient,
    options: Partial<CameraSyncRelayOptions> = {},
  ) {
    this.options = { ...DEFAULT_RELAY_OPTIONS, ...options };
  }

  private async dispatch(row: CameraSyncOutboxRow): Promise<boolean> {
    const payload = (row.payload ?? {}) as any;
    const traceId = extractTraceIdFromPayload(payload) || row.id;
    return runWithTraceContext(
      { traceId, requestId: traceId, service: "site-service", source: "outbox" },
      async () => {
        if (row.eventType === CAMERA_SYNC_EVENT.SITE_DELETED) {
          return (await this.cameraClient.notifySiteDeleted(payload)).notified;
        }
        if (row.eventType === CAMERA_SYNC_EVENT.ZONE_DELETED) {
          return (await this.cameraClient.notifyZoneDeleted(payload)).notified;
        }
        return false;
      },
    );
  }

  async relayPending(now: Date = new Date()) {
    const result = { delivered: 0, retried: 0, failed: 0 };
    const rows = await this.store.findDueCameraSyncEvents(this.options.batchSize, now);

    for (const row of rows) {
      let ok = false;
      let lastError: string | null = null;
      try {
        ok = await this.dispatch(row);
        if (!ok) lastError = "camera-service did not acknowledge event";
      } catch (err: unknown) {
        lastError = (err as Error)?.message || String(err);
      }

      if (ok) {
        await this.store.updateCameraSyncEvent(row.id, {
          status: CAMERA_SYNC_STATUS.DELIVERED,
          lastError: null,
        });
        result.delivered++;
        continue;
      }

      const attempts = row.attempts + 1;
      if (attempts >= this.options.maxAttempts) {
        await this.store.updateCameraSyncEvent(row.id, {
          status: CAMERA_SYNC_STATUS.FAILED,
          attempts,
          lastError,
        });
        console.error(
          `[CameraSyncOutbox] Giving up ${row.eventType} ${row.aggregateId} after ${attempts} attempts: ${lastError}`,
        );
        result.failed++;
        continue;
      }

      const delay = Math.min(
        this.options.baseDelayMs * 2 ** row.attempts,
        MAX_BACKOFF_MS,
      );
      await this.store.updateCameraSyncEvent(row.id, {
        status: CAMERA_SYNC_STATUS.PENDING,
        attempts,
        nextAttemptAt: new Date(now.getTime() + delay),
        lastError,
      });
      result.retried++;
    }

    return result;
  }

  start(intervalMs = 30_000): void {
    if (this.timer) return;
    this.timer = setInterval(() => {
      if (this.running) return;
      this.running = true;
      const promise = this.relayPending()
        .catch((err: unknown) =>
          console.warn(
            "[CameraSyncOutbox] Relay tick failed:",
            (err as Error)?.message || err,
          ),
        )
        .finally(() => {
          this.running = false;
          this.activeRelayPromise = null;
        });
      this.activeRelayPromise = promise;
    }, intervalMs);
    this.timer.unref();
  }

  async stop(): Promise<void> {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
    if (this.activeRelayPromise) {
      await Promise.race([
        this.activeRelayPromise.catch(() => {}),
        new Promise((resolve) => setTimeout(resolve, 3000)),
      ]);
    }
  }
}
