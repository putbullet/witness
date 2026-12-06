FROM nginx:1.30.0-alpine3.23

COPY infrastructure/nginx/default.conf /etc/nginx/conf.d/default.conf
COPY frontend/placeholder/index.html /usr/share/nginx/html/index.html

EXPOSE 80

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
    CMD wget -q -O /dev/null http://127.0.0.1/nginx-health || exit 1
