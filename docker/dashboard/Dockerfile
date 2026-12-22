FROM nginxinc/nginx-unprivileged:1.30.6-alpine3.24
# Pick up Alpine security fixes that are newer than the base image.
USER root
RUN apk upgrade --no-cache
USER 101
# The entrypoint fills in API_UPSTREAM at start. Compose calls the API "api", Helm does not.
ENV API_UPSTREAM=api:8000 NGINX_ENVSUBST_FILTER=API_UPSTREAM
COPY docker/dashboard/nginx.conf /etc/nginx/templates/default.conf.template
COPY backend/dashboard/index.html /usr/share/nginx/html/index.html
COPY backend/dashboard/app.js backend/dashboard/styles.css /usr/share/nginx/html/static/
