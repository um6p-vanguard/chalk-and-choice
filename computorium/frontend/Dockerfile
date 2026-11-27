FROM node:22-bookworm-slim AS build
WORKDIR /srv/frontend
COPY service.config.json /srv/service.config.json
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend ./
ARG SERVICE_SLUG=computorium
ARG NEXT_PUBLIC_API_ORIGIN=
ARG NEXT_PUBLIC_PORTAL_ORIGIN=
ENV NEXT_TELEMETRY_DISABLED=1
RUN npm run build

FROM node:22-bookworm-slim AS runtime
WORKDIR /srv/web
COPY --from=build /srv/frontend/.next/standalone ./
COPY --from=build /srv/frontend/.next/static ./.next/static
RUN mkdir -p /srv/web/.next/cache && chmod -R g=u /srv/web
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 PORT=3000 HOSTNAME=0.0.0.0
USER 10001
EXPOSE 3000
CMD ["node", "server.js"]
