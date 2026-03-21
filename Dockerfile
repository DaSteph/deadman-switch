FROM node:24-alpine

# Security: run as non-root
RUN addgroup -S deadman && adduser -S deadman -G deadman

WORKDIR /app

COPY package.json ./
RUN npm install --omit=dev && npm cache clean --force

COPY src/ ./src/
COPY public/ ./public/

# /data is the persistent volume for encrypted files (*.enc)
VOLUME ["/data"]

RUN chown -R deadman:deadman /app
USER deadman

EXPOSE 3000

CMD ["node", "src/server.js"]
