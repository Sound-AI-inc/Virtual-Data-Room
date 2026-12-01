FROM node:22-bookworm-slim
ENV NODE_ENV=production
WORKDIR /app
# build tools needed for native modules (better-sqlite3 via node-gyp) and vite
RUN apt-get update && apt-get install -y --no-install-recommends python3 make g++ && rm -rf /var/lib/apt/lists/*
COPY package*.json ./
# install all deps (incl. dev for vite build)
RUN npm ci --no-audit --no-fund
COPY . .
# build the Vite frontend into dist/client
RUN npm run build
# storage dir is a volume in production; never bake files into the image
RUN mkdir -p /app/storage/files /app/storage/tmp /app/data
EXPOSE 8443
USER node
CMD ["node", "server/index.js"]
