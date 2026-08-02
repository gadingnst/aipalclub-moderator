FROM node:20-alpine

# Install git for Baileys git dependencies
RUN apk add --no-cache git

WORKDIR /app

COPY package*.json ./
COPY node_modules ./node_modules
COPY . .

EXPOSE 3000

ENV PORT=3000
ENV SESSION_DIR=/app/session

VOLUME ["/app/session"]

CMD ["npm", "start"]
