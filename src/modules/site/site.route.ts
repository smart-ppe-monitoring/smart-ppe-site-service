import { Router } from "express";
import { siteController } from "./site.controller";
import { authMiddleware } from "../../middlewares/auth.middleware";
import { requireInternalServiceToken } from "../../middlewares/internal-auth.middleware";
import { maintenanceGuard } from "../../middlewares/maintenance.middleware";
import { requirePermission } from "../../middlewares/permission.middleware";
import { validate } from "../../middlewares/validate.middleware";
import { PERMISSIONS } from "../../common/constants/permission.constant";
import {
  siteIdParamSchema,
  siteDetailQuerySchema,
  zoneIdParamSchema,
  restrictedAreaIdParamSchema,
  createSiteSchema,
  updateSiteSchema,
  siteQuerySchema,
  createZoneSchema,
  createZoneDirectSchema,
  updateZoneSchema,
  zoneQuerySchema,
  updateSiteSafetyConfigSchema,
  createRestrictedAreaSchema,
  createRestrictedAreaDirectSchema,
  updateRestrictedAreaSchema,
  restrictedAreaQuerySchema,
  forceDeleteQuerySchema,
  checkSiteIdsExistsSchema,
} from "./site.validation";

// ── Internal Site Routes (/api/v1/sites/internal) ────────────────────────────
export const siteInternalRouter = Router();

siteInternalRouter.post(
  "/exists",
  requireInternalServiceToken,
  validate(checkSiteIdsExistsSchema),
  siteController.checkSitesExist,
);

siteInternalRouter.get(
  "/catalog",
  requireInternalServiceToken,
  siteController.getInternalCatalog,
);

// ── Site Routes (/api/v1/sites) ──────────────────────────────────────────────
export const siteRouter = Router();

siteRouter.get(
  "/",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_SITE_READ),
  validate(siteQuerySchema, "query"),
  siteController.findAllSites,
);

siteRouter.post(
  "/",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_SITE_MANAGE),
  validate(createSiteSchema),
  siteController.createSite,
);

siteRouter.get(
  "/:id",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_SITE_READ),
  validate(siteIdParamSchema, "params"),
  validate(siteDetailQuerySchema, "query"),
  siteController.findSiteById,
);

siteRouter.put(
  "/:id",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_SITE_MANAGE),
  validate(siteIdParamSchema, "params"),
  validate(updateSiteSchema),
  siteController.updateSite,
);

siteRouter.delete(
  "/:id",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_SITE_MANAGE),
  validate(siteIdParamSchema, "params"),
  validate(forceDeleteQuerySchema, "query"),
  siteController.deleteSite,
);

siteRouter.post(
  "/:id/archive",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_SITE_MANAGE),
  validate(siteIdParamSchema, "params"),
  siteController.archiveSite,
);

// Safety Config
siteRouter.get(
  "/:id/safety-config",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_SAFETY_CONFIG_READ),
  validate(siteIdParamSchema, "params"),
  siteController.getSafetyConfig,
);

siteRouter.put(
  "/:id/safety-config",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_SAFETY_CONFIG_MANAGE),
  validate(siteIdParamSchema, "params"),
  validate(updateSiteSafetyConfigSchema),
  siteController.updateSafetyConfig,
);

// Nested Site Zones
siteRouter.get(
  "/:id/zones",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_ZONE_READ),
  validate(siteIdParamSchema, "params"),
  validate(zoneQuerySchema, "query"),
  siteController.getSiteZones,
);

siteRouter.post(
  "/:id/zones",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_ZONE_MANAGE),
  validate(siteIdParamSchema, "params"),
  validate(createZoneSchema.omit({ siteId: true })),
  siteController.createSiteZone,
);

// Nested Site Restricted Areas
siteRouter.get(
  "/:id/restricted-areas",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_RESTRICTED_AREA_READ),
  validate(siteIdParamSchema, "params"),
  validate(restrictedAreaQuerySchema, "query"),
  siteController.getSiteRestrictedAreas,
);

siteRouter.post(
  "/:id/restricted-areas",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_RESTRICTED_AREA_MANAGE),
  validate(siteIdParamSchema, "params"),
  validate(createRestrictedAreaSchema.omit({ siteId: true })),
  siteController.createSiteRestrictedArea,
);

// ── Zone Routes (/api/v1/zones) ──────────────────────────────────────────────
export const zoneRouter = Router();

zoneRouter.get(
  "/",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_ZONE_READ),
  validate(zoneQuerySchema, "query"),
  siteController.findAllZones,
);

zoneRouter.post(
  "/",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_ZONE_MANAGE),
  validate(createZoneDirectSchema),
  siteController.createZone,
);

zoneRouter.get(
  "/:id",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_ZONE_READ),
  validate(zoneIdParamSchema, "params"),
  siteController.findZoneById,
);

zoneRouter.put(
  "/:id",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_ZONE_MANAGE),
  validate(zoneIdParamSchema, "params"),
  validate(updateZoneSchema),
  siteController.updateZone,
);

zoneRouter.delete(
  "/:id",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_ZONE_MANAGE),
  validate(zoneIdParamSchema, "params"),
  validate(forceDeleteQuerySchema, "query"),
  siteController.deleteZone,
);

zoneRouter.get(
  "/:id/restricted-areas",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_RESTRICTED_AREA_READ),
  validate(zoneIdParamSchema, "params"),
  validate(restrictedAreaQuerySchema, "query"),
  siteController.getZoneRestrictedAreas,
);

// ── Restricted Area Routes (/api/v1/restricted-areas) ─────────────────────────
export const restrictedAreaRouter = Router();

restrictedAreaRouter.get(
  "/",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_RESTRICTED_AREA_READ),
  validate(restrictedAreaQuerySchema, "query"),
  siteController.findAllRestrictedAreas,
);

restrictedAreaRouter.post(
  "/",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_RESTRICTED_AREA_MANAGE),
  validate(createRestrictedAreaDirectSchema),
  siteController.createRestrictedArea,
);

restrictedAreaRouter.get(
  "/:id",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_RESTRICTED_AREA_READ),
  validate(restrictedAreaIdParamSchema, "params"),
  siteController.findRestrictedAreaById,
);

restrictedAreaRouter.put(
  "/:id",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_RESTRICTED_AREA_MANAGE),
  validate(restrictedAreaIdParamSchema, "params"),
  validate(updateRestrictedAreaSchema),
  siteController.updateRestrictedArea,
);

restrictedAreaRouter.delete(
  "/:id",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_RESTRICTED_AREA_MANAGE),
  validate(restrictedAreaIdParamSchema, "params"),
  siteController.deleteRestrictedArea,
);
