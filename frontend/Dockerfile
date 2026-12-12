FROM nginxinc/nginx-unprivileged:mainline-alpine

# OS security updates on top of the base image; nginx itself still runs as uid 101.
USER root
RUN apk upgrade --no-cache
USER 101

COPY nginx.conf /etc/nginx/conf.d/default.conf
# Only the web assets are served (no Dockerfile, config or docs).
COPY *.html *.css /usr/share/nginx/html/
COPY js/ /usr/share/nginx/html/js/
COPY vendor/ /usr/share/nginx/html/vendor/
COPY dist/ /usr/share/nginx/html/dist/
COPY plugins/ /usr/share/nginx/html/plugins/
EXPOSE 8080
