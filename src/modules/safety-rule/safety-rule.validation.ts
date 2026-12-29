import { z } from "zod";
import { SAFETY_RULE_LIMITS } from "./safety-rule.constant";
import { RULE_CODE_REGEX } from "../../common/constants/rule-catalog.constant";
import { uuidSchema as commonUuidSchema } from "../../common/validations/common.validation";

export const uuidSchema = commonUuidSchema;

const TIME_HHMM_REGEX = /^([01]\d|2[0-3]):[0-5]\d$/;

export const ruleScheduleSchema = z.object({
  daysOfWeek: z
    .array(z.number().int().min(0).max(6))
    .min(1, "Cần chọn ít nhất một ngày trong tuần")
    .max(7),
  startTime: z
    .string()
    .regex(TIME_HHMM_REGEX, "startTime phải theo định dạng HH:mm"),
  endTime: z
    .string()
    .regex(TIME_HHMM_REGEX, "endTime phải theo định dạng HH:mm"),
  timezone: z.string().trim().min(1).max(64).default("Asia/Ho_Chi_Minh"),
});

export const ruleConfigItemSchema = z.object({
  code: z
    .string()
    .trim()
    .toUpperCase()
    .regex(RULE_CODE_REGEX, "Mã quy tắc không hợp lệ"),
  enabled: z.boolean().nullable().optional(),
  confirmationSeconds: z.number().min(0.5).max(60).nullable().optional(),
  cooldownSeconds: z.number().int().min(1).max(3600).nullable().optional(),
  minConfidence: z.number().min(0.05).max(0.99).nullable().optional(),
  severityOverride: z
    .enum(["LOW", "MEDIUM", "HIGH", "CRITICAL"])
    .nullable()
    .optional(),
  schedules: z.array(ruleScheduleSchema).max(20).nullable().optional(),
  extraParams: z.record(z.unknown()).nullable().optional(),
});

export const ruleConfigsArraySchema = z.array(ruleConfigItemSchema).max(100);

export const invalidateCacheSchema = z
  .object({
    siteId: uuidSchema.optional(),
    cameraId: uuidSchema.optional(),
  })
  .refine(
    (data) => Boolean(data.siteId || data.cameraId),
    "Phải cung cấp ít nhất siteId hoặc cameraId để xóa cache",
  );

export const siteIdParamSchema = z.object({
  siteId: uuidSchema,
});

export const cameraIdParamSchema = z.object({
  cameraId: uuidSchema,
});

const MODEL_VERSION_REGEX = /^[a-zA-Z0-9._-]+$/;

export const updateSiteSafetyConfigSchema = z
  .object({
    confidenceThreshold: z
      .number()
      .min(
        SAFETY_RULE_LIMITS.MIN_CONFIDENCE_THRESHOLD,
        `Ngưỡng độ tin cậy tối thiểu là ${SAFETY_RULE_LIMITS.MIN_CONFIDENCE_THRESHOLD}`,
      )
      .max(
        SAFETY_RULE_LIMITS.MAX_CONFIDENCE_THRESHOLD,
        `Ngưỡng độ tin cậy tối đa là ${SAFETY_RULE_LIMITS.MAX_CONFIDENCE_THRESHOLD}`,
      )
      .optional(),
    helmetConfirmationDuration: z
      .number()
      .min(
        SAFETY_RULE_LIMITS.MIN_CONFIRMATION_DURATION,
        `Thời gian xác nhận mũ bảo hộ tối thiểu là ${SAFETY_RULE_LIMITS.MIN_CONFIRMATION_DURATION} giây`,
      )
      .max(
        SAFETY_RULE_LIMITS.MAX_CONFIRMATION_DURATION,
        `Thời gian xác nhận mũ bảo hộ tối đa là ${SAFETY_RULE_LIMITS.MAX_CONFIRMATION_DURATION} giây`,
      )
      .optional(),
    confirmationDuration: z
      .number()
      .min(
        SAFETY_RULE_LIMITS.MIN_CONFIRMATION_DURATION,
        `Thời gian xác nhận tối thiểu là ${SAFETY_RULE_LIMITS.MIN_CONFIRMATION_DURATION} giây`,
      )
      .max(
        SAFETY_RULE_LIMITS.MAX_CONFIRMATION_DURATION,
        `Thời gian xác nhận tối đa là ${SAFETY_RULE_LIMITS.MAX_CONFIRMATION_DURATION} giây`,
      )
      .optional(),
    vestConfirmationDuration: z
      .number()
      .min(
        SAFETY_RULE_LIMITS.MIN_CONFIRMATION_DURATION,
        `Thời gian xác nhận áo phản quang tối thiểu là ${SAFETY_RULE_LIMITS.MIN_CONFIRMATION_DURATION} giây`,
      )
      .max(
        SAFETY_RULE_LIMITS.MAX_CONFIRMATION_DURATION,
        `Thời gian xác nhận áo phản quang tối đa là ${SAFETY_RULE_LIMITS.MAX_CONFIRMATION_DURATION} giây`,
      )
      .optional(),
    restrictedAreaConfirmationDuration: z
      .number()
      .min(
        SAFETY_RULE_LIMITS.MIN_CONFIRMATION_DURATION,
        `Thời gian xác nhận vùng cấm tối thiểu là ${SAFETY_RULE_LIMITS.MIN_CONFIRMATION_DURATION} giây`,
      )
      .max(
        SAFETY_RULE_LIMITS.MAX_CONFIRMATION_DURATION,
        `Thời gian xác nhận vùng cấm tối đa là ${SAFETY_RULE_LIMITS.MAX_CONFIRMATION_DURATION} giây`,
      )
      .optional(),
    cooldownDuration: z
      .number()
      .int()
      .min(
        SAFETY_RULE_LIMITS.MIN_COOLDOWN_DURATION,
        `Thời gian cooldown tối thiểu là ${SAFETY_RULE_LIMITS.MIN_COOLDOWN_DURATION} giây`,
      )
      .max(
        SAFETY_RULE_LIMITS.MAX_COOLDOWN_DURATION,
        `Thời gian cooldown tối đa là ${SAFETY_RULE_LIMITS.MAX_COOLDOWN_DURATION} giây`,
      )
      .optional(),
    enableNoHelmet: z.boolean().optional(),
    enableNoVest: z.boolean().optional(),
    enableRestrictedArea: z.boolean().optional(),
    ruleConfigs: ruleConfigsArraySchema.optional(),
    modelVersionId: z
      .string()
      .trim()
      .min(1)
      .max(100)
      .regex(
        MODEL_VERSION_REGEX,
        "Mã phiên bản mô hình chỉ gồm chữ cái, số, gạch dưới, gạch ngang và dấu chấm",
      )
      .refine((val) => !val.includes(".."), "Mã phiên bản không được chứa '..'")
      .nullable()
      .optional(),
  })
  .refine(
    (data) => Object.keys(data).length > 0,
    "Cần cung cấp ít nhất một trường để cập nhật",
  );

export const updateCameraSafetyConfigSchema = z
  .object({
    confidenceThreshold: z
      .number()
      .min(
        SAFETY_RULE_LIMITS.MIN_CONFIDENCE_THRESHOLD,
        `Ngưỡng độ tin cậy tối thiểu là ${SAFETY_RULE_LIMITS.MIN_CONFIDENCE_THRESHOLD}`,
      )
      .max(
        SAFETY_RULE_LIMITS.MAX_CONFIDENCE_THRESHOLD,
        `Ngưỡng độ tin cậy tối đa là ${SAFETY_RULE_LIMITS.MAX_CONFIDENCE_THRESHOLD}`,
      )
      .nullable()
      .optional(),
    helmetConfirmationDuration: z
      .number()
      .min(
        SAFETY_RULE_LIMITS.MIN_CONFIRMATION_DURATION,
        `Thời gian xác nhận mũ bảo hộ tối thiểu là ${SAFETY_RULE_LIMITS.MIN_CONFIRMATION_DURATION} giây`,
      )
      .max(
        SAFETY_RULE_LIMITS.MAX_CONFIRMATION_DURATION,
        `Thời gian xác nhận mũ bảo hộ tối đa là ${SAFETY_RULE_LIMITS.MAX_CONFIRMATION_DURATION} giây`,
      )
      .nullable()
      .optional(),
    confirmationDuration: z
      .number()
      .min(
        SAFETY_RULE_LIMITS.MIN_CONFIRMATION_DURATION,
        `Thời gian xác nhận tối thiểu là ${SAFETY_RULE_LIMITS.MIN_CONFIRMATION_DURATION} giây`,
      )
      .max(
        SAFETY_RULE_LIMITS.MAX_CONFIRMATION_DURATION,
        `Thời gian xác nhận tối đa là ${SAFETY_RULE_LIMITS.MAX_CONFIRMATION_DURATION} giây`,
      )
      .nullable()
      .optional(),
    vestConfirmationDuration: z
      .number()
      .min(
        SAFETY_RULE_LIMITS.MIN_CONFIRMATION_DURATION,
        `Thời gian xác nhận áo phản quang tối thiểu là ${SAFETY_RULE_LIMITS.MIN_CONFIRMATION_DURATION} giây`,
      )
      .max(
        SAFETY_RULE_LIMITS.MAX_CONFIRMATION_DURATION,
        `Thời gian xác nhận áo phản quang tối đa là ${SAFETY_RULE_LIMITS.MAX_CONFIRMATION_DURATION} giây`,
      )
      .nullable()
      .optional(),
    restrictedAreaConfirmationDuration: z
      .number()
      .min(
        SAFETY_RULE_LIMITS.MIN_CONFIRMATION_DURATION,
        `Thời gian xác nhận vùng cấm tối thiểu là ${SAFETY_RULE_LIMITS.MIN_CONFIRMATION_DURATION} giây`,
      )
      .max(
        SAFETY_RULE_LIMITS.MAX_CONFIRMATION_DURATION,
        `Thời gian xác nhận vùng cấm tối đa là ${SAFETY_RULE_LIMITS.MAX_CONFIRMATION_DURATION} giây`,
      )
      .nullable()
      .optional(),
    cooldownDuration: z
      .number()
      .int()
      .min(
        SAFETY_RULE_LIMITS.MIN_COOLDOWN_DURATION,
        `Thời gian cooldown tối thiểu là ${SAFETY_RULE_LIMITS.MIN_COOLDOWN_DURATION} giây`,
      )
      .max(
        SAFETY_RULE_LIMITS.MAX_COOLDOWN_DURATION,
        `Thời gian cooldown tối đa là ${SAFETY_RULE_LIMITS.MAX_COOLDOWN_DURATION} giây`,
      )
      .nullable()
      .optional(),
    enableNoHelmet: z.boolean().nullable().optional(),
    enableNoVest: z.boolean().nullable().optional(),
    enableRestrictedArea: z.boolean().nullable().optional(),
    ruleConfigs: ruleConfigsArraySchema.optional(),
    modelVersionId: z
      .string()
      .trim()
      .min(1)
      .max(100)
      .regex(
        MODEL_VERSION_REGEX,
        "Mã phiên bản mô hình chỉ gồm chữ cái, số, gạch dưới, gạch ngang và dấu chấm",
      )
      .refine((val) => !val.includes(".."), "Mã phiên bản không được chứa '..'")
      .nullable()
      .optional(),
  })
  .refine(
    (data) => Object.keys(data).length > 0,
    "Cần cung cấp ít nhất một trường để cập nhật",
  );

export const updateZoneSafetyConfigSchema = z
  .object({
    ruleConfigs: ruleConfigsArraySchema.optional(),
    modelVersionId: z
      .string()
      .trim()
      .min(1)
      .max(100)
      .regex(
        MODEL_VERSION_REGEX,
        "Mã phiên bản mô hình chỉ gồm chữ cái, số, gạch dưới, gạch ngang và dấu chấm",
      )
      .refine((val) => !val.includes(".."), "Mã phiên bản không được chứa '..'")
      .nullable()
      .optional(),
  })
  .refine(
    (data) => Object.keys(data).length > 0,
    "Cần cung cấp ít nhất một trường để cập nhật",
  );

export const effectiveSafetyConfigQuerySchema = z
  .object({
    siteId: uuidSchema.optional(),
    zoneId: uuidSchema.optional(),
    cameraId: uuidSchema.optional(),
  })
  .refine(
    (data) => !!data.siteId || !!data.zoneId || !!data.cameraId,
    "Cần cung cấp ít nhất siteId, zoneId hoặc cameraId để tính toán cấu hình hiệu lực",
  );
