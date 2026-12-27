# Build the static Vite bundle, then serve it with unprivileged nginx on 8080.
# VITE_CP_BASE is baked in at build time: /api (nginx same-origin proxy) for live,
# empty -> demo mode; frontend still needs ?scan=<id> for live report fetches.
FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
# Explicit source copies (plus .dockerignore) so host node_modules/dist can never
# merge over the Linux npm ci tree. tsconfig.json includes only src/.
COPY tsconfig.json vite.config.ts index.html ./
COPY src ./src
COPY public ./public
ARG VITE_CP_BASE=""
ENV VITE_CP_BASE=$VITE_CP_BASE
RUN npm run build

FROM nginxinc/nginx-unprivileged:alpine
COPY --from=build /app/dist /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf
EXPOSE 8080
