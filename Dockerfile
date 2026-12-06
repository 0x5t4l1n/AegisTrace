FROM node:24-trixie-slim AS build
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci
COPY dashboard ./dashboard
COPY shared ./shared
RUN npm run build && install -d -m 0700 /admin-state && touch /admin-state/.volume-owner

FROM gcr.io/distroless/cc-debian13:nonroot
WORKDIR /app
COPY --from=build /usr/local/bin/node /usr/local/bin/node
COPY --from=build --chown=65532:65532 /admin-state /state
COPY --from=build /src/dashboard/dist ./dashboard/dist
COPY admin/server.mjs ./admin/server.mjs
ENV KERNVIGIL_ADMIN_CONTAINER=1 KERNVIGIL_ADMIN_STATE=/state
LABEL org.opencontainers.image.title="KernVigil Admin" org.opencontainers.image.description="KernVigil local administration console — Vigilance at the Core." org.opencontainers.image.source="https://github.com/0x5t4l1n/KERNVIGIL" org.opencontainers.image.version="1.0.0-rc.2" org.opencontainers.image.licenses="MIT"
USER 65532:65532
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD ["/usr/local/bin/node","-e","fetch('http://127.0.0.1:'+(process.env.KERNVIGIL_ADMIN_PORT||8080)+'/health').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"]
CMD ["/usr/local/bin/node","admin/server.mjs"]
