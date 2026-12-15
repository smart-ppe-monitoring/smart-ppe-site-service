import { Request, Response, NextFunction } from "express";
import { SiteService, siteService } from "./site.service";
import {
  CreateSiteDto,
  UpdateSiteDto,
  SiteQueryDto,
  CreateZoneDto,
  UpdateZoneDto,
  ZoneQueryDto,
  UpdateSiteSafetyConfigDto,
  CreateRestrictedAreaDto,
  UpdateRestrictedAreaDto,
  RestrictedAreaQueryDto,
} from "./site.dto";
import { extractTokenFromRequest } from "../../middlewares/auth.middleware";

export class SiteController {
  private readonly service: SiteService;

  constructor(service?: SiteService) {
    this.service = service || siteService;
  }

  // ── Site Endpoints ─────────────────────────────────────────────────────────
  createSite = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const body = req.body as CreateSiteDto;
      const result = await this.service.createSite(body, req.user?.id, req.user);
      res.status(201).json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  findSiteById = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { id } = req.params;
      const q = req.query as Record<string, unknown>;
      const result = await this.service.findSiteById(id, req.user, {
        includeZones: q.includeZones === true || q.includeZones === "true",
        includeSafetyConfigs:
          q.includeSafetyConfigs === undefined
            ? true
            : q.includeSafetyConfigs === true || q.includeSafetyConfigs === "true",
      });
      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  findAllSites = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const query = req.query as unknown as SiteQueryDto;
      const result = await this.service.findAllSites(query, req.user);
      res.json({
        success: true,
        data: result.data || result.items,
        meta: result.meta,
      });
    } catch (error) {
      next(error);
    }
  };

  updateSite = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { id } = req.params;
      const body = req.body as UpdateSiteDto;
      const result = await this.service.updateSite(id, body, req.user?.id, req.user);
      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  deleteSite = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { id } = req.params;
      const force = req.query.force === "true";
      const result = await this.service.deleteSite(id, force, req.user?.id, req.user);
      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  archiveSite = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { id } = req.params;
      const result = await this.service.archiveSite(id, req.user);
      res.json({
        success: true,
        message: "Lưu trữ công trường thành công",
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  // ── Safety Config Endpoints ────────────────────────────────────────────────
  getSafetyConfig = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { id } = req.params;
      const result = await this.service.getSafetyConfig(id, req.user);
      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  updateSafetyConfig = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { id } = req.params;
      const body = req.body as UpdateSiteSafetyConfigDto;
      const updatedBy = req.user?.id;
      const result = await this.service.updateSafetyConfig(
        id,
        body,
        updatedBy,
        req.user,
        extractTokenFromRequest(req),
      );
      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  // ── Site Nested Resources ──────────────────────────────────────────────────
  getSiteZones = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { id } = req.params;
      const query = req.query as unknown as ZoneQueryDto;
      const result = await this.service.findAllZones({
        ...query,
        siteId: id,
      }, req.user);
      res.json({
        success: true,
        data: result.data || result.items,
        meta: result.meta,
      });
    } catch (error) {
      next(error);
    }
  };

  createSiteZone = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { id } = req.params;
      const body = req.body as Omit<CreateZoneDto, "siteId">;
      const result = await this.service.createZone({
        ...body,
        siteId: id,
      }, req.user);
      res.status(201).json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  getSiteRestrictedAreas = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const { id } = req.params;
      const query = req.query as unknown as RestrictedAreaQueryDto;
      const result = await this.service.findAllRestrictedAreas({
        ...query,
        siteId: id,
      }, req.user);
      res.json({
        success: true,
        data: result.data || result.items,
        meta: result.meta,
      });
    } catch (error) {
      next(error);
    }
  };

  createSiteRestrictedArea = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const { id } = req.params;
      const body = req.body as Omit<CreateRestrictedAreaDto, "siteId">;
      const result = await this.service.createRestrictedArea({
        ...body,
        siteId: id,
      }, req.user);
      res.status(201).json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  // ── Zone Endpoints ─────────────────────────────────────────────────────────
  createZone = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const body = req.body as CreateZoneDto;
      const result = await this.service.createZone(body, req.user);
      res.status(201).json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  findZoneById = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { id } = req.params;
      const result = await this.service.findZoneById(id, req.user);
      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  findAllZones = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const query = req.query as unknown as ZoneQueryDto;
      const result = await this.service.findAllZones(query, req.user);
      res.json({
        success: true,
        data: result.data || result.items,
        meta: result.meta,
      });
    } catch (error) {
      next(error);
    }
  };

  updateZone = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { id } = req.params;
      const body = req.body as UpdateZoneDto;
      const result = await this.service.updateZone(id, body, req.user);
      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  deleteZone = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { id } = req.params;
      const force = req.query.force === "true";
      const result = await this.service.deleteZone(id, force, req.user);
      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  getZoneRestrictedAreas = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const { id } = req.params;
      const query = req.query as unknown as RestrictedAreaQueryDto;
      const result = await this.service.findRestrictedAreasByZone(id, query, req.user);
      res.json({
        success: true,
        data: result.data || result.items,
        meta: result.meta,
      });
    } catch (error) {
      next(error);
    }
  };

  // ── Restricted Area Endpoints ──────────────────────────────────────────────
  createRestrictedArea = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const body = req.body as CreateRestrictedAreaDto;
      const result = await this.service.createRestrictedArea(body, req.user);
      res.status(201).json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  findRestrictedAreaById = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const { id } = req.params;
      const result = await this.service.findRestrictedAreaById(id, req.user);
      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  findAllRestrictedAreas = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const query = req.query as unknown as RestrictedAreaQueryDto;
      const result = await this.service.findAllRestrictedAreas(query, req.user);
      res.json({
        success: true,
        data: result.data || result.items,
        meta: result.meta,
      });
    } catch (error) {
      next(error);
    }
  };

  updateRestrictedArea = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const { id } = req.params;
      const body = req.body as UpdateRestrictedAreaDto;
      const result = await this.service.updateRestrictedArea(id, body, req.user);
      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  deleteRestrictedArea = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const { id } = req.params;
      const result = await this.service.deleteRestrictedArea(id, req.user);
      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  checkSitesExist = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const { siteIds } = req.body as { siteIds: string[] };
      const data = await this.service.checkSitesExist(siteIds);
      res.json({
        success: true,
        data,
      });
    } catch (error) {
      next(error);
    }
  };

  getInternalCatalog = async (
    _req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const data = await this.service.getInternalSiteCatalog();
      res.json({
        success: true,
        data,
      });
    } catch (error) {
      next(error);
    }
  };
}

export const siteController = new SiteController();
