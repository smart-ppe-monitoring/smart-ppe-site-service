import { Router } from "express";
import { safetyRuleController } from "./safety-rule.controller";
import { ruleCatalogController } from "./rule-catalog.controller";
import { authMiddleware } from "../../middlewares/auth.middleware";
import { maintenanceGuard } from "../../middlewares/maintenance.middleware";
import { requireInternalServiceToken } from "../../middlewares/internal-auth.middleware";
import {
  requireAdminRole,
  requirePermission,
} from "../../middlewares/permission.middleware";
import { validate } from "../../middlewares/validate.middleware";
import {
  siteIdParamSchema,
  cameraIdParamSchema,
  updateSiteSafetyConfigSchema,
  updateZoneSafetyConfigSchema,
  updateCameraSafetyConfigSchema,
  effectiveSafetyConfigQuerySchema,
  invalidateCacheSchema,
} from "./safety-rule.validation";
import {
  archiveRuleCatalogSchema,
  catalogIdParamSchema,
  createRuleCatalogSchema,
  listRuleCatalogQuerySchema,
  updateRuleCatalogSchema,
  zoneIdParamSchema,
} from "./rule-catalog.validation";
import { PERMISSIONS } from "../../common/constants/permission.constant";

const router = Router();
const internalRouter = Router();
const controller = safetyRuleController;

// ── 0. Internal M2M Endpoints (Dành cho AI Live Engine 24/7 — mounted outside requireGatewayOrigin) ──
internalRouter.get(
  "/system-default",
  requireInternalServiceToken,
  controller.getSystemDefault,
);

internalRouter.get(
  "/effective",
  requireInternalServiceToken,
  validate(effectiveSafetyConfigQuerySchema, "query"),
  controller.getInternalEffectiveConfig,
);

internalRouter.get(
  "/catalog",
  requireInternalServiceToken,
  validate(listRuleCatalogQuerySchema, "query"),
  ruleCatalogController.listCatalog,
);

// ── 0b. Dynamic Safety Rule Catalog (Public read for authenticated users, ADMIN write) ──
router.get(
  "/catalog",
  authMiddleware,
  maintenanceGuard(),
  validate(listRuleCatalogQuerySchema, "query"),
  ruleCatalogController.listCatalog,
);

router.post(
  "/catalog",
  authMiddleware,
  maintenanceGuard(),
  requireAdminRole,
  validate(createRuleCatalogSchema),
  ruleCatalogController.createRule,
);

router.patch(
  "/catalog/:id",
  authMiddleware,
  maintenanceGuard(),
  requireAdminRole,
  validate(catalogIdParamSchema, "params"),
  validate(updateRuleCatalogSchema),
  ruleCatalogController.updateRule,
);

router.patch(
  "/catalog/:id/archive",
  authMiddleware,
  maintenanceGuard(),
  requireAdminRole,
  validate(catalogIdParamSchema, "params"),
  validate(archiveRuleCatalogSchema),
  ruleCatalogController.archiveRule,
);

// ── 1. System Default ────────────────────────────────────────────────────────
router.get(
  "/system-default",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_SAFETY_CONFIG_READ),
  controller.getSystemDefault,
);

// ── 2. Effective Configuration Resolution (Dành cho AI Pipeline & UI) ─────────
router.get(
  "/effective",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_SAFETY_CONFIG_READ),
  validate(effectiveSafetyConfigQuerySchema, "query"),
  controller.getEffectiveConfig,
);

// ── 3. Site Safety Config ────────────────────────────────────────────────────
router.get(
  "/sites/:siteId",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_SAFETY_CONFIG_READ),
  validate(siteIdParamSchema, "params"),
  controller.getSiteSafetyConfig,
);

router.put(
  "/sites/:siteId",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_SAFETY_CONFIG_MANAGE),
  validate(siteIdParamSchema, "params"),
  validate(updateSiteSafetyConfigSchema),
  controller.updateSiteSafetyConfig,
);

// ── 3b. Zone Safety Config Overrides (3-Tier Policy) ────────────────────────
router.get(
  "/zones/:zoneId",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_SAFETY_CONFIG_READ),
  validate(zoneIdParamSchema, "params"),
  controller.getZoneSafetyConfig,
);

router.put(
  "/zones/:zoneId",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_SAFETY_CONFIG_MANAGE),
  validate(zoneIdParamSchema, "params"),
  validate(updateZoneSafetyConfigSchema),
  controller.updateZoneSafetyConfig,
);

router.delete(
  "/zones/:zoneId",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_SAFETY_CONFIG_MANAGE),
  validate(zoneIdParamSchema, "params"),
  controller.deleteZoneSafetyConfig,
);

// ── 4. Camera Safety Config Overrides ────────────────────────────────────────
router.get(
  "/cameras/:cameraId",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_SAFETY_CONFIG_READ),
  validate(cameraIdParamSchema, "params"),
  controller.getCameraSafetyConfig,
);

router.put(
  "/cameras/:cameraId",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_SAFETY_CONFIG_MANAGE),
  validate(cameraIdParamSchema, "params"),
  validate(updateCameraSafetyConfigSchema),
  controller.updateCameraSafetyConfig,
);

router.delete(
  "/cameras/:cameraId",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_SAFETY_CONFIG_MANAGE),
  validate(cameraIdParamSchema, "params"),
  controller.deleteCameraSafetyConfig,
);

// ── 5. Cache Invalidation ────────────────────────────────────────────────────
router.post(
  "/cache/invalidate",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_SAFETY_CONFIG_MANAGE),
  validate(invalidateCacheSchema),
  controller.invalidateCache,
);

export const safetyRuleInternalRouter = internalRouter;
export const safetyRuleRouter = router;
export default router;
