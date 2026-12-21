FROM php:8.3-apache

# ca-certificates is what TiDB Cloud's TLS verification uses; pdo_mysql is what
# db.php uses; curl is used by the Brevo mailer; rewrite is required for .htaccess.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libcurl4-openssl-dev \
    && rm -rf /var/lib/apt/lists/* \
    && docker-php-ext-install pdo_mysql curl \
    && a2enmod rewrite

# Render routes public traffic to $PORT, which defaults to 10000
# (https://render.com/docs/web-services#port-binding). Apache's default site
# listens on 80, so move both the listener and the vhost to 10000.
RUN sed -ri 's/^Listen 80$/Listen 10000/' /etc/apache2/ports.conf \
    && sed -ri 's/<VirtualHost \*:80>/<VirtualHost *:10000>/' /etc/apache2/sites-available/000-default.conf

# Allow the project's .htaccess (HTTPS redirect + dotfile deny) to take effect.
RUN printf '%s\n' \
        '<Directory /var/www/>' \
        '    Options Indexes FollowSymLinks' \
        '    AllowOverride All' \
        '    Require all granted' \
        '</Directory>' \
        > /etc/apache2/conf-available/allowoverride.conf \
    && a2enconf allowoverride

# TiDB Cloud serves TLS with a public root; the image's system bundle already
# contains it, so use that instead of a file that only exists on your PC.
ENV TIDB_SSL_CA=/etc/ssl/certs/ca-certificates.crt

COPY . /var/www/html/

EXPOSE 10000
