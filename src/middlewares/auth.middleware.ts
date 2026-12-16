import { Request, Response, NextFunction } from "express";
import jwt from "jsonwebtoken";
import { jwtConfig } from "../config/jwt.config";
import { AppError } from "../common/errors/app-error";
import { ERROR_CODE } from "../common/errors/error-code";
import { JWT_PURPOSE, JWT_ALGORITHM } from "../common/constants/jwt.constant";
import { hashApiKey } from "../common/helpers/crypto.helper";
import { defaultJwksResolver } from "../common/helpers/jwks.helper";
import { getSharedRateLimitRedisClient } from "./rate-limit.middleware";
import {
  isTokenRevoked,
  registerRevocationRedisProvider,
} from "../common/helpers/token-revocation.helper";

registerRevocationRedisProvider(getSharedRateLimitRedisClient);

async function verifyRs256TokenWithJwks(
  token: string,
  kid?: string,
): Promise<any> {
  const staticKey = jwtConfig.publicKey;
  const jwksUri = (jwtConfig as any).authJwksUrl as string | undefined;

  if (staticKey) {
    try {
      return jwt.verify(token, staticKey, {
        algorithms: [JWT_ALGORITHM.RS256],
      });
    } catch (err) {
      if (
        !kid ||
        !jwksUri ||
        err instanceof jwt.TokenExpiredError ||
        err instanceof jwt.NotBeforeError
      ) {
        throw err;
      }
    }
  }

  if (!jwksUri) {
    throw new AppError(
      "Cấu hình khóa công khai RS256 chưa sẵn sàng",
      500,
      ERROR_CODE.INTERNAL_SERVER_ERROR,
    );
  }

  const resolvedKey = await defaultJwksResolver.resolveKey(
    jwksUri,
    kid,
    Boolean(staticKey && kid),
  );
  return jwt.verify(token, resolvedKey, {
    algorithms: [JWT_ALGORITHM.RS256],
  });
}

export function extractTokenFromRequest(req: Request): string | undefined {
  const authHeader = req.headers?.authorization;
  if (authHeader && authHeader.startsWith("Bearer ")) {
    const bearer = authHeader.slice(7).trim();
    if (bearer) return bearer;
  }
  return req.cookies?.accessToken;
}

export type ApiKeyResolver = (key: string) => Promise<{
  user: Express.Request["user"];
  apiKey: NonNullable<Express.Request["apiKey"]>;
} | null> | {
  user: Express.Request["user"];
  apiKey: NonNullable<Express.Request["apiKey"]>;
} | null;

let apiKeyResolver: ApiKeyResolver | null = null;

export function setApiKeyResolver(resolver: ApiKeyResolver | null): void {
  apiKeyResolver = resolver;
}

function assertValidAccessTokenClaims(payload: any): void {
  if (
    payload.type === "TEMP" ||
    !payload.purpose ||
    payload.purpose !== JWT_PURPOSE.ACCESS
  ) {
    throw new AppError(
      "Token không có quyền truy cập API nghiệp vụ",
      401,
      ERROR_CODE.UNAUTHORIZED,
    );
  }

  if (payload.mustChangePassword === true || payload.mustChangePassword === "true") {
    throw new AppError(
      "Yêu cầu đổi mật khẩu trước khi tiếp tục",
      403,
      ERROR_CODE.FORBIDDEN,
    );
  }
}

export async function authMiddleware(
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> {
  // SEC-23: Completely disallow query parameter tokens on all endpoints to prevent proxy log leakage
  if (req.query?.token || req.query?.ticket || req.query?.access_token) {
    next(
      new AppError(
        "Không được phép truyền token xác thực qua query string",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      ),
    );
    return;
  }

  // SEC-25: Authenticate via API Key when x-api-key header is present
  const apiKeyHeader = (req.headers["x-api-key"] ||
    req.headers["x-api-key".toLowerCase()]) as string | undefined;

  if (apiKeyHeader && typeof apiKeyHeader === "string") {
    const trimmedKey = apiKeyHeader.trim();
    if (!trimmedKey) {
      next(new AppError("API Key không hợp lệ", 401, ERROR_CODE.UNAUTHORIZED));
      return;
    }

    // 1. Check if a custom / mock resolver is registered (for testing or extensions)
    if (apiKeyResolver) {
      try {
        const resolved = await apiKeyResolver(trimmedKey);
        if (resolved) {
          req.user = resolved.user;
          req.apiKey = resolved.apiKey;
          return next();
        }
      } catch (err: any) {
        return next(err);
      }
    }

    // 2. Try verifying as an RS256 JWT M2M API token (hỗ trợ cả static key lẫn runtime AUTH_JWKS_URL)
    if (trimmedKey.split(".").length === 3 && (jwtConfig.publicKey || (jwtConfig as any).authJwksUrl)) {
      try {
        const decodedApi = jwt.decode(trimmedKey, { complete: true });
        if (decodedApi && typeof decodedApi === "object" && decodedApi.header?.alg === JWT_ALGORITHM.RS256) {
          const payload: any = await verifyRs256TokenWithJwks(
            trimmedKey,
            typeof decodedApi.header.kid === "string" ? decodedApi.header.kid : undefined,
          );
          if (payload && typeof payload === "object") {
            assertValidAccessTokenClaims(payload);
            const hasApiKeyClaim = Boolean(
              payload.apiKeyId || payload.keyId || payload.type === "API_KEY",
            );
            if (!hasApiKeyClaim) {
              throw new AppError(
                "Token không phải API Key hợp lệ",
                401,
                ERROR_CODE.UNAUTHORIZED,
              );
            }
            const apiKeyUserId = payload.id || payload.sub;
            if (
              await isTokenRevoked(
                {
                  userId: apiKeyUserId,
                  roleId: payload.roleId,
                  iat: payload.iat,
                },
                getSharedRateLimitRedisClient(),
              )
            ) {
              return next(
                new AppError(
                  "Phiên đăng nhập hoặc quyền hạn đã bị thu hồi",
                  401,
                  ERROR_CODE.TOKEN_REVOKED,
                ),
              );
            }
            req.user = {
              id: apiKeyUserId,
              email: payload.email || "",
              role: payload.role || "API_CLIENT",
              roleId: payload.roleId,
              siteId: payload.siteId || null,
              siteIds: Array.isArray(payload.siteIds)
                ? payload.siteIds
                : payload.siteId
                  ? [payload.siteId]
                  : [],
              permissions: Array.isArray(payload.permissions)
                ? payload.permissions
                : undefined,
            };
            req.apiKey = {
              id: payload.apiKeyId || payload.keyId || payload.sub || "api-key-jwt",
              name: payload.apiKeyName || payload.name || "API Key",
              prefix: payload.apiKeyPrefix || payload.prefix || "ak_",
              permissions: Array.isArray(payload.apiKeyPermissions)
                ? payload.apiKeyPermissions
                : Array.isArray(payload.permissions)
                  ? payload.permissions
                  : [],
            };
            return next();
          }
        }
      } catch (err: any) {
        if (err instanceof AppError) {
          return next(err);
        }
        // Fall through to Redis lookup
      }
    }

    // 3. Try looking up in Redis cache (keyed by sha256 hash of API key)
    const redis = getSharedRateLimitRedisClient();
    if (redis) {
      try {
        const keyHash = hashApiKey(trimmedKey);
        const cachedRaw = await redis.get(`apikey:${keyHash}`);
        if (cachedRaw) {
          const cached = JSON.parse(cachedRaw);
          if (cached && cached.isActive !== false) {
            if (cached.expiresAt && new Date(cached.expiresAt).getTime() <= Date.now()) {
              return next(new AppError("API Key không hợp lệ hoặc đã hết hạn", 401, ERROR_CODE.UNAUTHORIZED));
            }
            if (cached.user?.isActive === false) {
              return next(new AppError("Tài khoản đã bị vô hiệu hóa", 403, ERROR_CODE.USER_INACTIVE));
            }
            if (
              cached.user?.mustChangePassword === true ||
              cached.user?.mustChangePassword === "true"
            ) {
              return next(new AppError("Yêu cầu đổi mật khẩu trước khi tiếp tục", 403, ERROR_CODE.FORBIDDEN));
            }
            req.user = {
              id: cached.user?.id || cached.userId,
              email: cached.user?.email || "",
              role: cached.user?.role?.name || cached.user?.role || "API_CLIENT",
              roleId: cached.user?.roleId,
              siteId: cached.user?.siteId || null,
              siteIds: Array.isArray(cached.user?.siteIds)
                ? cached.user.siteIds
                : cached.user?.siteId
                  ? [cached.user.siteId]
                  : [],
              permissions: Array.isArray(cached.user?.permissions)
                ? cached.user.permissions
                : [],
            };
            req.apiKey = {
              id: cached.id,
              name: cached.name || "API Key",
              prefix: cached.prefix || trimmedKey.slice(0, 8),
              permissions: Array.isArray(cached.permissions) ? cached.permissions : [],
            };
            return next();
          }
        }
      } catch {
        // Redis lookup failure
      }
    }

    next(new AppError("API Key không hợp lệ hoặc đã hết hạn", 401, ERROR_CODE.UNAUTHORIZED));
    return;
  }

  const token = extractTokenFromRequest(req);

  if (!token) {
    next(new AppError("Unauthorized", 401, ERROR_CODE.UNAUTHORIZED));
    return;
  }

  try {
    const decoded = jwt.decode(token, { complete: true });
    if (!decoded || typeof decoded !== "object" || !decoded.header) {
      next(new AppError("Token không hợp lệ", 401, ERROR_CODE.UNAUTHORIZED));
      return;
    }

    const { alg, kid } = decoded.header;
    let payload: any;

    if (alg !== JWT_ALGORITHM.RS256) {
      next(
        new AppError(
          `Thuật toán '${alg}' không được chấp nhận. Hệ thống chỉ hỗ trợ RS256.`,
          401,
          ERROR_CODE.UNAUTHORIZED,
        ),
      );
      return;
    }

    const jwksUri = (jwtConfig as any).authJwksUrl as string | undefined;
    if (!jwtConfig.publicKey && !jwksUri) {
      next(
        new AppError(
          "Cấu hình khóa công khai RS256 chưa sẵn sàng",
          500,
          ERROR_CODE.INTERNAL_SERVER_ERROR,
        ),
      );
      return;
    }

    payload = await verifyRs256TokenWithJwks(
      token,
      typeof kid === "string" ? kid : undefined,
    );

    if (!payload || typeof payload !== "object") {
      next(new AppError("Token không hợp lệ", 401, ERROR_CODE.UNAUTHORIZED));
      return;
    }

    // SEC-02 + SEC-11: Reject temp/non-ACCESS/omitted-purpose tokens and mustChangePassword=true
    try {
      assertValidAccessTokenClaims(payload);
    } catch (claimErr) {
      next(claimErr);
      return;
    }

    // Immediate Redis revocation check (fail-open if Redis unavailable)
    const userId = payload.id || payload.sub;
    if (
      await isTokenRevoked(
        {
          userId,
          roleId: payload.roleId,
          iat: payload.iat,
        },
        getSharedRateLimitRedisClient(),
      )
    ) {
      next(
        new AppError(
          "Phiên đăng nhập hoặc quyền hạn đã bị thu hồi",
          401,
          ERROR_CODE.TOKEN_REVOKED,
        ),
      );
      return;
    }

    // SEC-03: Extract tenancy scoping claims (siteId, siteIds) for BOLA protection
    req.user = {
      id: payload.id || payload.sub,
      email: payload.email,
      role: payload.role,
      roleId: payload.roleId,
      siteId: payload.siteId || null,
      siteIds: Array.isArray(payload.siteIds)
        ? payload.siteIds
        : payload.siteId
          ? [payload.siteId]
          : [],
      permissions: Array.isArray(payload.permissions) ? payload.permissions : undefined,
    };

    next();
  } catch (error) {
    next(new AppError("Token xác thực không hợp lệ hoặc đã hết hạn", 401, ERROR_CODE.UNAUTHORIZED));
  }
}
