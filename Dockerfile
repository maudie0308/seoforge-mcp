FROM apify/actor-node:20 AS build
USER root
WORKDIR /opt/seoforge
COPY package*.json tsconfig.json ./
RUN npm ci --include=dev --no-audit
COPY src ./src
RUN npm run build

FROM apify/actor-node:20
USER root
WORKDIR /opt/seoforge
RUN mkdir -p /opt/seoforge/.actor && chown -R 1000:1000 /opt/seoforge
USER 1000:1000
ENV HOME=/opt/seoforge
COPY --chown=1000:1000 package*.json ./
RUN npm ci --omit=dev --no-audit && npm cache clean --force
COPY --from=build --chown=1000:1000 /opt/seoforge/dist ./dist
COPY --chown=1000:1000 .actor/openapi.json ./.actor/openapi.json
EXPOSE 8080
CMD ["npm", "start"]
