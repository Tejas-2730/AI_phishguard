# syntax=docker/dockerfile:1
# ===================================================================
# PhishGuard – Frontend (React SPA) image
#   docker build -t phishguard-frontend .
# ===================================================================

# ── Stage 1: builder — install deps + build static bundle ──
FROM node:20-alpine AS builder

WORKDIR /app

# npm ci requires the lockfile; explicit copy layers maximize cache reuse
COPY package.json package-lock.json ./
RUN npm ci

COPY . .

ARG VITE_API_URL=/api/v1
ENV VITE_API_URL=$VITE_API_URL
RUN npm run build

# ── Stage 2: runtime — non-root nginx ──
# nginxinc/nginx-unprivileged runs the master process as an unprivileged
# user (port 8080) instead of root, per container security best practices.
FROM nginxinc/nginx-unprivileged:alpine

COPY --from=builder /app/dist /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf

EXPOSE 8080

# busybox wget ships with alpine
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget -qO- http://127.0.0.1:8080/ >/dev/null 2>&1 || exit 1

CMD ["nginx", "-g", "daemon off;"]
