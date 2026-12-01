FROM node:20-alpine
ENV NODE_ENV=production
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev --no-audit --no-fund
COPY . .
# storage dir is a volume in production; never bake files into the image
RUN mkdir -p /app/storage/files /app/storage/tmp /app/data
EXPOSE 8443
USER node
CMD ["node", "server/index.js"]
