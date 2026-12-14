import { z } from "zod";
import {
  SITE_STATUS,
  ZONE_STATUS,
  RESTRICTED_AREA_STATUS,
} from "../../common/constants/site.constant";

const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export const uuidSchema = z
  .string()
  .trim()
  .regex(UUID_REGEX, "ID phải là định dạng UUID hợp lệ");

export const siteIdParamSchema = z.object({
  id: uuidSchema,
});

const optionalBooleanQuery = z.preprocess((val) => {
  if (val === "true" || val === true) return true;
  if (val === "false" || val === false) return false;
  return undefined;
}, z.boolean().optional());

export const siteDetailQuerySchema = z.object({
  includeZones: optionalBooleanQuery.default(false),
  includeSafetyConfigs: optionalBooleanQuery.default(true),
});

export const zoneIdParamSchema = z.object({
  id: uuidSchema,
});

export const restrictedAreaIdParamSchema = z.object({
  id: uuidSchema,
});

const CODE_REGEX = /^[A-Z0-9_-]+$/i;

export function isValidCalendarDate(val: string): boolean {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(val)) return false;
  const [yStr, mStr, dStr] = val.split("-");
  const year = Number(yStr);
  const month = Number(mStr);
  const day = Number(dStr);
  const date = new Date(Date.UTC(year, month - 1, day));
  return (
    date.getUTCFullYear() === year &&
    date.getUTCMonth() === month - 1 &&
    date.getUTCDate() === day
  );
}

const optionalCalendarDateSchema = z
  .string()
  .regex(/^\d{4}-\d{2}-\d{2}$/, "Ngày phải theo định dạng YYYY-MM-DD")
  .refine(isValidCalendarDate, "Ngày không tồn tại trong lịch")
  .optional();

const nullableCalendarDateSchema = z
  .string()
  .regex(/^\d{4}-\d{2}-\d{2}$/, "Ngày phải theo định dạng YYYY-MM-DD")
  .refine(isValidCalendarDate, "Ngày không tồn tại trong lịch")
  .nullable()
  .optional();

export const forceDeleteQuerySchema = z.object({
  force: z.enum(["true", "false"]).optional(),
});

// ── Contact Officer Schemas ──────────────────────────────────────────────────
export const contactOfficerSchema = z.object({
  userId: uuidSchema.nullable().optional(),
  name: z
    .string({ required_error: "Tên cán bộ an toàn là bắt buộc" })
    .trim()
    .min(2, "Tên cán bộ an toàn phải có ít nhất 2 ký tự")
    .max(150, "Tên cán bộ an toàn không được vượt quá 150 ký tự"),
  role: z.string().trim().max(100).nullable().optional(),
  roleTitle: z.string().trim().max(100).nullable().optional(),
  phone: z.string().trim().regex(/^(\+84|0)\d{9,10}$/, "Số điện thoại không hợp lệ").nullable().optional(),
  phones: z
    .array(z.string().trim().min(5, "Số điện thoại không hợp lệ").max(30))
    .max(10, "Tối đa 10 số điện thoại")
    .optional(),
  email: z.string().trim().email("Email không hợp lệ").max(150).nullable().optional(),
  isPrimary: z.boolean().optional(),
});

// ── Site Schemas ─────────────────────────────────────────────────────────────
const siteBaseSchema = z.object({
  name: z
    .string({ required_error: "Tên công trường là bắt buộc" })
    .trim()
    .min(2, "Tên công trường phải có ít nhất 2 ký tự")
    .max(150, "Tên công trường không được vượt quá 150 ký tự"),
  code: z
    .string({ required_error: "Mã công trường là bắt buộc" })
    .trim()
    .min(2, "Mã công trường phải có ít nhất 2 ký tự")
    .max(50, "Mã công trường không được vượt quá 50 ký tự")
    .regex(CODE_REGEX, "Mã công trường chỉ gồm chữ cái, số, gạch dưới và gạch ngang"),
  address: z.string().trim().max(500).optional(),
  description: z.string().trim().max(1000).optional(),
  contactPerson: z.string().trim().max(150).nullable().optional(),
  contactPhone: z.string().trim().max(100).nullable().optional(),
  contactOfficers: z.array(contactOfficerSchema).max(50, "Tối đa 50 cán bộ an toàn").nullable().optional(),
  status: z
    .enum(
      [
        SITE_STATUS.ACTIVE,
        SITE_STATUS.INACTIVE,
        SITE_STATUS.COMPLETED,
        SITE_STATUS.ARCHIVED,
      ],
      { errorMap: () => ({ message: "Trạng thái công trường không hợp lệ" }) },
    )
    .optional(),
  startDate: optionalCalendarDateSchema.refine(
    () => true,
    "Ngày bắt đầu phải theo định dạng YYYY-MM-DD",
  ),
  endDate: optionalCalendarDateSchema.refine(
    () => true,
    "Ngày kết thúc phải theo định dạng YYYY-MM-DD",
  ),
});

export const createSiteSchema = siteBaseSchema.refine(
  (data) => {
    if (data.startDate && data.endDate) {
      return new Date(data.endDate) >= new Date(data.startDate);
    }
    return true;
  },
  {
    message: "Ngày kết thúc phải lớn hơn hoặc bằng ngày bắt đầu",
    path: ["endDate"],
  },
);

export const updateSiteSchema = siteBaseSchema
  .extend({
    address: z.string().trim().max(500).nullable().optional(),
    description: z.string().trim().max(1000).nullable().optional(),
    startDate: nullableCalendarDateSchema,
    endDate: nullableCalendarDateSchema,
  })
  .partial()
  .refine(
    (data) => Object.keys(data).length > 0,
    "Cần cung cấp ít nhất một trường để cập nhật",
  )
  .refine(
    (data) => {
      if (data.startDate && data.endDate) {
        return new Date(data.endDate) >= new Date(data.startDate);
      }
      return true;
    },
    {
      message: "Ngày kết thúc phải lớn hơn hoặc bằng ngày bắt đầu",
      path: ["endDate"],
    },
  );

export const siteQuerySchema = z.object({
  page: z.coerce
    .number()
    .int()
    .min(1)
    .max(10000, "Số trang không được vượt quá 10,000")
    .default(1),
  limit: z.coerce.number().int().min(1).max(100).default(20),
  search: z.string().trim().max(100).optional(),
  status: z
    .enum([
      SITE_STATUS.ACTIVE,
      SITE_STATUS.INACTIVE,
      SITE_STATUS.COMPLETED,
      SITE_STATUS.ARCHIVED,
    ])
    .optional(),
  sortBy: z.enum(["name", "code", "createdAt", "status"]).optional(),
  sortOrder: z.enum(["asc", "desc"]).optional(),
});

// ── Zone Schemas ─────────────────────────────────────────────────────────────
export const createZoneSchema = z.object({
  siteId: uuidSchema.optional(),
  name: z
    .string({ required_error: "Tên phân khu là bắt buộc" })
    .trim()
    .min(2, "Tên phân khu phải có ít nhất 2 ký tự")
    .max(150, "Tên phân khu không được vượt quá 150 ký tự"),
  code: z
    .string({ required_error: "Mã phân khu là bắt buộc" })
    .trim()
    .min(2, "Mã phân khu phải có ít nhất 2 ký tự")
    .max(50, "Mã phân khu không được vượt quá 50 ký tự")
    .regex(CODE_REGEX, "Mã phân khu chỉ gồm chữ cái, số, gạch dưới và gạch ngang"),
  description: z.string().trim().max(1000).optional(),
  status: z
    .enum(
      [
        ZONE_STATUS.ACTIVE,
        ZONE_STATUS.INACTIVE,
        ZONE_STATUS.MAINTENANCE,
      ],
      { errorMap: () => ({ message: "Trạng thái phân khu không hợp lệ" }) },
    )
    .optional(),
});

export const updateZoneSchema = createZoneSchema
  .omit({ siteId: true })
  .extend({
    description: z.string().trim().max(1000).nullable().optional(),
  })
  .partial()
  .refine(
    (data) => Object.keys(data).length > 0,
    "Cần cung cấp ít nhất một trường để cập nhật",
  );

export const zoneQuerySchema = z.object({
  page: z.coerce
    .number()
    .int()
    .min(1)
    .max(10000, "Số trang không được vượt quá 10,000")
    .default(1),
  limit: z.coerce.number().int().min(1).max(100).default(20),
  search: z.string().trim().max(100).optional(),
  siteId: uuidSchema.optional(),
  status: z
    .enum([
      ZONE_STATUS.ACTIVE,
      ZONE_STATUS.INACTIVE,
      ZONE_STATUS.MAINTENANCE,
    ])
    .optional(),
  sortBy: z.enum(["name", "code", "createdAt", "status"]).optional(),
  sortOrder: z.enum(["asc", "desc"]).optional(),
});

// ── Safety Config Schemas (canonical single-source re-export) ────────────────
export { updateSiteSafetyConfigSchema } from "../safety-rule/safety-rule.validation";

// ── Restricted Area Schemas ──────────────────────────────────────────────────
export const polygonPointSchema = z.object({
  x: z
    .number({ required_error: "Tọa độ x là bắt buộc" })
    .finite("Tọa độ x phải là số hữu hạn")
    .min(0, "Tọa độ x không được âm")
    .max(100000, "Tọa độ x không được vượt quá 100,000"),
  y: z
    .number({ required_error: "Tọa độ y là bắt buộc" })
    .finite("Tọa độ y phải là số hữu hạn")
    .min(0, "Tọa độ y không được âm")
    .max(100000, "Tọa độ y không được vượt quá 100,000"),
});

export const createRestrictedAreaSchema = z.object({
  siteId: uuidSchema.optional(),
  zoneId: uuidSchema.nullable().optional(),
  name: z
    .string({ required_error: "Tên vùng hạn chế là bắt buộc" })
    .trim()
    .min(2, "Tên vùng hạn chế phải có ít nhất 2 ký tự")
    .max(150, "Tên vùng hạn chế không được vượt quá 150 ký tự"),
  description: z.string().trim().max(1000).nullable().optional(),
  boundary: z
    .array(polygonPointSchema, {
      required_error: "Tọa độ đa giác (boundary) là bắt buộc",
    })
    .min(3, "Đa giác vùng hạn chế phải có tối thiểu 3 điểm tọa độ")
    .max(50, "Đa giác vùng hạn chế không được vượt quá 50 điểm tọa độ"),
  status: z
    .enum([RESTRICTED_AREA_STATUS.ACTIVE, RESTRICTED_AREA_STATUS.INACTIVE], {
      errorMap: () => ({ message: "Trạng thái vùng hạn chế không hợp lệ" }),
    })
    .optional(),
});

export const updateRestrictedAreaSchema = z
  .object({
    zoneId: uuidSchema.nullable().optional(),
    name: z.string().trim().min(2).max(150).optional(),
    description: z.string().trim().max(1000).nullable().optional(),
    boundary: z
      .array(polygonPointSchema)
      .min(3, "Đa giác vùng hạn chế phải có tối thiểu 3 điểm tọa độ")
      .max(50, "Đa giác vùng hạn chế không được vượt quá 50 điểm tọa độ")
      .optional(),
    status: z
      .enum([RESTRICTED_AREA_STATUS.ACTIVE, RESTRICTED_AREA_STATUS.INACTIVE])
      .optional(),
  })
  .refine(
    (data) => Object.keys(data).length > 0,
    "Cần cung cấp ít nhất một trường để cập nhật",
  );

export const restrictedAreaQuerySchema = z.object({
  page: z.coerce
    .number()
    .int()
    .min(1)
    .max(10000, "Số trang không được vượt quá 10,000")
    .default(1),
  limit: z.coerce.number().int().min(1).max(100).default(20),
  search: z.string().trim().max(100).optional(),
  siteId: uuidSchema.optional(),
  zoneId: uuidSchema.optional(),
  status: z
    .enum([RESTRICTED_AREA_STATUS.ACTIVE, RESTRICTED_AREA_STATUS.INACTIVE])
    .optional(),
  sortBy: z.enum(["name", "createdAt", "status"]).optional(),
  sortOrder: z.enum(["asc", "desc"]).optional(),
});

export const createZoneDirectSchema = createZoneSchema.extend({
  siteId: uuidSchema,
});

export const createRestrictedAreaDirectSchema = createRestrictedAreaSchema.extend({
  siteId: uuidSchema,
});

export const checkSiteIdsExistsSchema = z.object({
  siteIds: z
    .array(uuidSchema)
    .max(100, "Tối đa 100 công trường trong một lần kiểm tra"),
});


