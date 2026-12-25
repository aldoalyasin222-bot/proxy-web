FROM node:22-alpine
WORKDIR /app
COPY server.js package.json ./
COPY public ./public
ENV PORT=3000
USER node
EXPOSE 3000
CMD ["node", "--max-old-space-size=256", "server.js"]
