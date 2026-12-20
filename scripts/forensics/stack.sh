#!/usr/bin/env bash
# Add what a self-hosted server usually runs to the "web" testbed: nginx in
# front of Apache, fail2ban, a backup job, MariaDB, and Docker with three
# containers. Experiments 5, 7 and 8 start here.
# shellcheck disable=SC2016 # the dollar signs belong to PHP
set -Eeuo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q nginx-light fail2ban mariadb-server docker.io gcc libc6-dev sshpass python3-yaml >/dev/null

# nginx listens on 8080 and passes to Apache, which logs the client's address.
cat > /etc/nginx/sites-available/default <<'CONF'
server {
  listen 8080 default_server;
  location / { proxy_pass http://127.0.0.1:80; proxy_set_header X-Forwarded-For $remote_addr; }
}
CONF
systemctl restart nginx

mkdir -p /var/backups/www
printf '15 3 * * * root tar -czf /var/backups/www/site.tar.gz -C /var/www html\n' > /etc/cron.d/site-backup

# The host's own site takes uploads too, as a small PHP application does.
printf '<?php move_uploaded_file($_FILES["f"]["tmp_name"], "/var/www/html/uploads/".basename($_FILES["f"]["name"])); echo "saved"; ?>' > /var/www/html/upload.php

# Two accounts people log in to: one by key, one by password.
useradd -m -s /bin/bash ops
useradd -m -s /bin/bash bob
echo 'bob:correct-horse-staple' | chpasswd
printf 'PasswordAuthentication yes\n' > /etc/ssh/sshd_config.d/10-passwords.conf
systemctl restart ssh

systemctl enable --now docker >/dev/null
# Three ordinary services. The PHP image has an upload directory and writes
# sessions to /tmp; the Redis-backed one preloads jemalloc as several
# published images do.
mkdir -p /srv/caddy
cat > /srv/caddy/Caddyfile <<'CONF'
:80 {
  log {
    output stdout
    format json
  }
  reverse_proxy /photos/* photos:80
  root * /srv
  file_server
}
CONF
echo ok > /srv/caddy/index.html
mkdir -p /srv/build && cat > /srv/build/Dockerfile <<'CONF'
FROM php:8.3-apache
RUN mkdir -p /var/www/html/photos/uploads && chown www-data:www-data /var/www/html/photos/uploads \
 && printf '<?php session_start(); $_SESSION["n"]=($_SESSION["n"]??0)+1; echo "ok"; ?>' > /var/www/html/photos/index.php \
 && printf '<?php move_uploaded_file($_FILES["f"]["tmp_name"], "/var/www/html/photos/uploads/".basename($_FILES["f"]["name"])); echo "saved"; ?>' > /var/www/html/photos/upload.php
CONF
docker build -q -t local/photos /srv/build >/dev/null
cat > /srv/build/Dockerfile.cache <<'CONF'
FROM debian:12-slim
RUN apt-get update -q && apt-get install -y -q --no-install-recommends redis-server libjemalloc2 && rm -rf /var/lib/apt/lists/*
ENV LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libjemalloc.so.2
CMD ["redis-server", "--protected-mode", "no"]
CONF
docker build -q -t local/cache -f /srv/build/Dockerfile.cache /srv/build >/dev/null
docker network create apps >/dev/null
docker run -d --name photos --network apps --restart unless-stopped local/photos >/dev/null
docker run -d --name proxy --network apps --restart unless-stopped -p 8081:80 -v /srv/caddy/Caddyfile:/etc/caddy/Caddyfile:ro -v /srv/caddy:/srv:ro caddy:2 >/dev/null
docker run -d --name cache --network apps --restart unless-stopped local/cache >/dev/null
echo stack_ok
