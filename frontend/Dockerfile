FROM nginx:1.30.0-alpine3.23

COPY infrastructure/nginx/default.conf /etc/nginx/conf.d/default.conf
COPY frontend/placeholder/index.html /usr/share/nginx/html/index.html

EXPOSE 80
