import { z } from "zod";
import {
  AI_STRATEGY_TYPE_VALUES,
  RULE_CATEGORY_VALUES,
  RULE_CODE_REGEX,
} from "../../common/constants/rule-catalog.constant";
import { uuidSchema } from "../../common/validations/common.validation";

const HEX_COLOR_REGEX = /^#[0-9A-Fa-f]{6}$/;
const SEVERITY_VALUES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"] as const;

export const catalogIdParamSchema = z.object({
  id: uuidSchema,
});

export const zoneIdParamSchema = z.object({
  zoneId: uuidSchema,
});

export const listRuleCatalogQuerySchema = z.object({
  category: z.enum(RULE_CATEGORY_VALUES).optional(),
  includeArchived: z
    .union([z.boolean(), z.enum(["true", "false"])])
    .transform((v) => v === true || v === "true")
    .optional()
    .default(false),
});

export const ruleDefaultParamsSchema = z.object({
  enabled: z.boolean().default(true),
  confirmationSeconds: z.number().min(0.5).max(60).default(2),
  cooldownSeconds: z.number().int().min(1).max(3600).default(30),
  minConfidence: z.number().min(0.05).max(0.99).default(0.65),
  graceSeconds: z.number().min(0).max(10).optional(),
});

export const ruleAiMetadataSchema = z
  .object({
    targetClass: z.string().trim().min(1).max(64).optional(),
    aliases: z.array(z.string().trim().min(1).max(64)).max(30).optional(),
    bodyRegion: z
      .enum(["head", "face", "torso", "hands", "feet", "full_body", "none"])
      .optional(),
    iouMin: z.number().min(0).max(1).optional(),
    xMargin: z.number().min(0).max(2).optional(),
    yMin: z.number().min(-1).max(2).optional(),
    yMax: z.number().min(-1).max(2).optional(),
    presenceMode: z.enum(["ABSENCE", "PRESENCE"]).optional(),
  })
  .passthrough();

export const createRuleCatalogSchema = z.object({
  code: z
    .string({ required_error: "Mã quy tắc là bắt buộc" })
    .trim()
    .toUpperCase()
    .regex(
      RULE_CODE_REGEX,
      "Mã quy tắc chỉ gồm chữ in hoa, số và dấu gạch dưới (2–64 ký tự)",
    ),
  category: z.enum(RULE_CATEGORY_VALUES, {
    errorMap: () => ({ message: "Nhóm quy tắc không hợp lệ" }),
  }),
  displayNameVi: z
    .string({ required_error: "Tên hiển thị tiếng Việt là bắt buộc" })
    .trim()
    .min(2)
    .max(120),
  displayNameEn: z
    .string({ required_error: "Tên hiển thị tiếng Anh là bắt buộc" })
    .trim()
    .min(2)
    .max(120),
  icon: z.string().trim().min(1).max(64).default("ShieldAlert"),
  colorHex: z
    .string()
    .trim()
    .regex(HEX_COLOR_REGEX, "colorHex phải có định dạng #RRGGBB")
    .default("#f59e0b"),
  defaultSeverity: z.enum(SEVERITY_VALUES).default("HIGH"),
  alertTemplateVi: z
    .string()
    .trim()
    .min(3)
    .max(500)
    .default("Phát hiện {displayName} tại camera {cameraName} ({zoneName})"),
  aiStrategyType: z.enum(AI_STRATEGY_TYPE_VALUES).default("PPE_BODY_REGION"),
  aiRuleMetadata: ruleAiMetadataSchema.default({}),
  defaultParams: ruleDefaultParamsSchema.default({
    enabled: false,
    confirmationSeconds: 2,
    cooldownSeconds: 30,
    minConfidence: 0.65,
  }),
  sortOrder: z.number().int().min(0).max(9999).default(100),
});

export const updateRuleCatalogSchema = z
  .object({
    category: z.enum(RULE_CATEGORY_VALUES).optional(),
    displayNameVi: z.string().trim().min(2).max(120).optional(),
    displayNameEn: z.string().trim().min(2).max(120).optional(),
    icon: z.string().trim().min(1).max(64).optional(),
    colorHex: z
      .string()
      .trim()
      .regex(HEX_COLOR_REGEX, "colorHex phải có định dạng #RRGGBB")
      .optional(),
    defaultSeverity: z.enum(SEVERITY_VALUES).optional(),
    alertTemplateVi: z.string().trim().min(3).max(500).optional(),
    aiStrategyType: z.enum(AI_STRATEGY_TYPE_VALUES).optional(),
    aiRuleMetadata: ruleAiMetadataSchema.optional(),
    defaultParams: ruleDefaultParamsSchema.partial().optional(),
    sortOrder: z.number().int().min(0).max(9999).optional(),
  })
  .refine(
    (data) => Object.keys(data).length > 0,
    "Cần cung cấp ít nhất một trường để cập nhật danh mục quy tắc",
  );

export const archiveRuleCatalogSchema = z.object({
  isArchived: z.boolean({
    required_error: "Trường isArchived là bắt buộc",
  }),
});

export type CreateRuleCatalogDto = z.infer<typeof createRuleCatalogSchema>;
export type UpdateRuleCatalogDto = z.infer<typeof updateRuleCatalogSchema>;
export type ArchiveRuleCatalogDto = z.infer<typeof archiveRuleCatalogSchema>;
export type ListRuleCatalogQueryDto = z.infer<typeof listRuleCatalogQuerySchema>;
