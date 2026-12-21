FROM nginxinc/nginx-unprivileged:1.27-alpine
COPY docker/dashboard/nginx.conf /etc/nginx/conf.d/default.conf
COPY backend/dashboard/index.html /usr/share/nginx/html/index.html
COPY backend/dashboard/app.js backend/dashboard/styles.css /usr/share/nginx/html/static/
