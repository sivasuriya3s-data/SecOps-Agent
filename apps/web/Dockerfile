FROM node:22-slim
RUN corepack enable
WORKDIR /app
COPY package.json pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY . .
# NEXT_PUBLIC_* are baked in at build time. The defaults suit production, where one host serves
# the app, the API (/api) and sign-in (/auth), so one image works on any domain.
ARG NEXT_PUBLIC_API_URL=""
ARG NEXT_PUBLIC_KEYCLOAK_URL=/auth
ARG NEXT_PUBLIC_CONTROL_URL=""
ARG NEXT_PUBLIC_DEMO=""
RUN pnpm build
USER node
EXPOSE 3001
CMD ["pnpm", "start"]
