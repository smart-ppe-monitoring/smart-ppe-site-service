import { AppError } from "../../common/errors/app-error";
import { ERROR_CODE } from "../../common/errors/error-code";
import { SITE_STATUS } from "../../common/constants/site.constant";

/**
 * SEC-14: Chặn mọi thao tác ghi trên công trường đã ARCHIVED / COMPLETED / INACTIVE.
 * Dùng chung cho SiteService và SafetyRuleService để hai endpoint cập nhật cấu hình không lệch guard.
 */
export function assertSiteActive(site: { status?: string | null }): void {
  if (
    site.status === SITE_STATUS.ARCHIVED ||
    site.status === SITE_STATUS.COMPLETED ||
    site.status === SITE_STATUS.INACTIVE
  ) {
    throw new AppError(
      `Không thể thao tác trên công trường đã ${site.status.toLowerCase()}`,
      400,
      ERROR_CODE.INVALID_STATE,
    );
  }
}
