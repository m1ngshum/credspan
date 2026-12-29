FROM node:26.15.1-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS build
WORKDIR /source
RUN npm install --global pnpm@12.18.0 --no-audit --no-fund
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY patches patches
COPY apps/api/package.json apps/api/package.json
COPY apps/console/package.json apps/console/package.json
COPY packages/sdk/package.json packages/sdk/package.json
COPY packages/mcp/package.json packages/mcp/package.json
COPY ops/.cache/native /opt/credspan-native
COPY ops/seed-native.mjs ops/native-lock.json ops/
RUN pnpm install --frozen-lockfile --ignore-scripts && node ops/seed-native.mjs && pnpm rebuild @openwallet-foundation/askar-nodejs koffi cbor-extract
COPY apps apps
COPY packages packages
COPY docs/assets/brand docs/assets/brand
RUN pnpm -r build && pnpm --filter @credspan/api deploy --prod --legacy /runtime
# A private checkout can leave copied files readable only by the build user.
RUN chmod 0644 /runtime/package.json && chmod -R a+rX /source/apps/console/dist

FROM gcr.io/distroless/nodejs26-debian13:nonroot@sha256:1999add58ac3e8267655ac284abb7a518edd4bc39c2d41fa77beb50844421661
ENV PATH="/nodejs/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
ENTRYPOINT []
ARG SOURCE_REVISION=unqualified
LABEL org.opencontainers.image.source="https://github.com/m1ngshum/credspan" org.opencontainers.image.revision=$SOURCE_REVISION
WORKDIR /app/apps/api
COPY --from=build /runtime ./
COPY --from=build /source/apps/console/dist /app/apps/console/dist
COPY ops/init-volumes.mjs /app/ops/init-volumes.mjs
USER 65532:65532
EXPOSE 3000
HEALTHCHECK --interval=5s --timeout=4s --start-period=10s CMD ["node", "-e", "fetch('http://127.0.0.1:3000/health/ready',{signal:AbortSignal.timeout(3000)}).then(r=>{if(!r.ok)process.exit(1)}).catch(()=>process.exit(1))"]
CMD ["node", "dist/src/main.js"]
