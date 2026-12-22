# Alpine's own nginx package gets security fixes sooner than the ready-made nginx images do.
FROM alpine:3.24
RUN apk upgrade --no-cache && apk add --no-cache nginx gettext-envsubst

# Compose calls the API "api", Helm uses the release name, so it is filled in at start.
ENV API_UPSTREAM=api:8000
COPY docker/dashboard/nginx.conf /etc/nginx/nightwatch.conf.template
COPY backend/dashboard/index.html /usr/share/nginx/html/index.html
COPY backend/dashboard/app.js backend/dashboard/styles.css /usr/share/nginx/html/static/

USER 101:101
EXPOSE 8080
CMD ["sh", "-c", "envsubst '$API_UPSTREAM' < /etc/nginx/nightwatch.conf.template > /tmp/nginx.conf && exec nginx -e /dev/stderr -c /tmp/nginx.conf -g 'daemon off;'"]
