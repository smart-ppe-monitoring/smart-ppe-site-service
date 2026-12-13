# ── Stage 1: deps ──
FROM node:22-alpine AS deps
RUN apk add --no-cache libc6-compat openssl git
WORKDIR /app
RUN corepack enable && corepack prepare pnpm@9.15.0 --activate
COPY package.json pnpm-lock.yaml* ./
COPY prisma ./prisma/
RUN pnpm install --frozen-lockfile

# ── Stage 2: builder ──
FROM node:22-alpine AS builder
RUN apk add --no-cache libc6-compat openssl git
WORKDIR /app
RUN corepack enable && corepack prepare pnpm@9.15.0 --activate
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN pnpm exec prisma generate && pnpm build && cp -r node_modules/@prisma/client-site /tmp/client-site && pnpm prune --prod && mkdir -p node_modules/@prisma && cp -r /tmp/client-site node_modules/@prisma/client-site && rm -rf /tmp/client-site

# ── Stage 3: runner ──
FROM node:22-alpine AS runner
RUN apk add --no-cache libc6-compat openssl tini
WORKDIR /app
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/prisma ./prisma
COPY --from=builder /app/keys ./keys
COPY package.json ./
USER node

EXPOSE 8891
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:8891/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
ENTRYPOINT ["/sbin/tini", "--"]
CMD ["node", "dist/server.js"]
