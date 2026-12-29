import { Request, Response, NextFunction } from "express";
import { RuleCatalogService, ruleCatalogService } from "./rule-catalog.service";
import {
  ArchiveRuleCatalogDto,
  CreateRuleCatalogDto,
  ListRuleCatalogQueryDto,
  UpdateRuleCatalogDto,
} from "./rule-catalog.validation";

export class RuleCatalogController {
  private readonly service: RuleCatalogService;

  constructor(service?: RuleCatalogService) {
    this.service = service || ruleCatalogService;
  }

  listCatalog = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const data = await this.service.listCatalog(
        req.query as unknown as ListRuleCatalogQueryDto,
      );
      res.json({
        success: true,
        data,
      });
    } catch (error) {
      next(error);
    }
  };

  createRule = async (
    req: Request<unknown, unknown, CreateRuleCatalogDto>,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const data = await this.service.createRule(req.body);
      res.status(201).json({
        success: true,
        message: "Tạo quy tắc an toàn mới trong danh mục thành công",
        data,
      });
    } catch (error) {
      next(error);
    }
  };

  updateRule = async (
    req: Request<{ id: string }, unknown, UpdateRuleCatalogDto>,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const data = await this.service.updateRule(req.params.id, req.body);
      res.json({
        success: true,
        message: "Cập nhật quy tắc an toàn trong danh mục thành công",
        data,
      });
    } catch (error) {
      next(error);
    }
  };

  archiveRule = async (
    req: Request<{ id: string }, unknown, ArchiveRuleCatalogDto>,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const data = await this.service.setArchived(
        req.params.id,
        req.body.isArchived,
      );
      res.json({
        success: true,
        message: req.body.isArchived
          ? "Đã lưu trữ quy tắc an toàn (dữ liệu lịch sử vẫn được bảo toàn)"
          : "Đã khôi phục quy tắc an toàn",
        data,
      });
    } catch (error) {
      next(error);
    }
  };
}

export const ruleCatalogController = new RuleCatalogController();
