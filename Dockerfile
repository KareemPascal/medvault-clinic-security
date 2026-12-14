# ============================================
# Multi-stage Dockerfile for Clinic Management System
# Stage 1: Build the React app
# Stage 2: Serve with hardened Nginx
# ============================================

# ------ Stage 1: Build ------
FROM node:22-alpine AS builder

# Security: Don't run npm as root where possible
# But we need root for initial setup, then switch
WORKDIR /app

# Copy only package files first for better layer caching
COPY package.json package-lock.json ./

# Install dependencies with clean install for reproducibility
# --ignore-scripts prevents arbitrary code execution from postinstall scripts
RUN npm ci --ignore-scripts

# Copy source code (filtered by .dockerignore)
COPY . .

# Build args for Firebase config (injected at build time, not baked as secrets)
ARG VITE_FIREBASE_API_KEY
ARG VITE_FIREBASE_AUTH_DOMAIN
ARG VITE_FIREBASE_PROJECT_ID
ARG VITE_FIREBASE_STORAGE_BUCKET
ARG VITE_FIREBASE_MESSAGING_SENDER_ID
ARG VITE_FIREBASE_APP_ID
ARG VITE_FIREBASE_MEASUREMENT_ID

# Build the production bundle
RUN npm run build

# ------ Stage 2: Production ------
FROM nginx:1.27-alpine AS production

# Security: Remove default nginx config and server tokens
RUN rm -rf /etc/nginx/conf.d/default.conf \
    && rm -rf /usr/share/nginx/html/*

# Copy custom hardened Nginx configuration
COPY nginx/nginx.conf /etc/nginx/nginx.conf
COPY nginx/security-headers.conf /etc/nginx/security-headers.conf
COPY nginx/security-headers-ssl.conf /etc/nginx/security-headers-ssl.conf

# Copy built app from builder stage
COPY --from=builder /app/dist /usr/share/nginx/html

# Security: Create non-root user to run nginx
RUN addgroup -g 1001 -S appgroup && \
    adduser -u 1001 -S appuser -G appgroup && \
    # Nginx needs to write to these dirs - create them owned by appuser
    mkdir -p /var/cache/nginx/client_temp \
             /var/cache/nginx/proxy_temp \
             /var/cache/nginx/fastcgi_temp \
             /var/cache/nginx/uwsgi_temp \
             /var/cache/nginx/scgi_temp \
             /var/run && \
    chown -R appuser:appgroup /var/cache/nginx /var/run /usr/share/nginx/html && \
    # Remove unnecessary system files to reduce attack surface
    rm -rf /docker-entrypoint.d/ && \
    # Make nginx binary non-writable
    chmod 555 /usr/sbin/nginx

# Security: Switch to non-root user
USER appuser

# Expose HTTP and HTTPS ports
EXPOSE 8080 443

# Health check for container orchestration (hits port 8080 health endpoint)
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget --no-verbose --tries=1 --spider http://localhost:8080/health || exit 1

# Start nginx in foreground
CMD ["nginx", "-g", "daemon off;"]
