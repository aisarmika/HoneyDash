FROM nginxinc/nginx-unprivileged:stable-alpine

COPY nginx.conf /etc/nginx/conf.d/default.conf
# Only the web assets are served (no Dockerfile, config or docs).
COPY *.html *.js *.css /usr/share/nginx/html/
COPY dist/ /usr/share/nginx/html/dist/
COPY plugins/ /usr/share/nginx/html/plugins/
EXPOSE 8080
