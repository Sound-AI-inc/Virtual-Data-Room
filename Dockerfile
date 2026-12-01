FROM node:22-bookworm-slim AS dependencies
WORKDIR /app
RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 make g++ \
    && rm -rf /var/lib/apt/lists/*
COPY package.json package-lock.json ./
RUN npm_config_build_from_source=true npm_config_nodedir=/usr/local \
    npm ci --include=dev --no-audit --no-fund
COPY client ./client
COPY public ./public
RUN npm run build && npm prune --omit=dev --omit=optional --no-audit --no-fund

FROM node:22-bookworm-slim
ENV NODE_ENV=production HOST=0.0.0.0
WORKDIR /app
COPY --from=dependencies /app/node_modules ./node_modules
COPY --from=dependencies /app/dist/client ./dist/client
COPY package.json ./
COPY server ./server
COPY public ./public
RUN chmod -R a+rX /app/server /app/public /app/dist \
    && chmod a+r /app/package.json \
    && install -d -m 0700 -o node -g node /app/data /app/storage \
    /app/storage/files /app/storage/tmp /app/storage/mail
EXPOSE 8443
USER node
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s CMD ["node", "-e", "fetch('http://127.0.0.1:'+(process.env.PORT||8443)+'/api/health',{signal:AbortSignal.timeout(4000)}).then(r=>{if(!r.ok)process.exit(1)}).catch(()=>process.exit(1))"]
CMD ["node", "server/index.js"]
