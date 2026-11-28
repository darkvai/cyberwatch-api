# syntax=docker/dockerfile:1

FROM node:26-alpine AS deps
WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force

FROM node:26-alpine AS runner
WORKDIR /app

ENV NODE_ENV=production
ENV PORT=5000

COPY --from=deps --chown=node:node /app/node_modules ./node_modules
COPY --chown=node:node . .

USER node

EXPOSE 5000

HEALTHCHECK --interval=15s --timeout=3s --start-period=15s --retries=3 \
  CMD node -e "const net = require('net'); const s = net.connect(process.env.PORT || 5000, '127.0.0.1', () => { s.end(); process.exit(0); }); s.on('error', () => process.exit(1));"

CMD ["node", "server.js"]