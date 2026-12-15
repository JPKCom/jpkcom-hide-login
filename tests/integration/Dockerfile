# Test server for the integration tests: one Apache, every site below /sites/<name>,
# reached as http://<name>.lab.test:18099. The base image ships mod_remoteip with the
# private ranges trusted, so a test chooses its client address with X-Forwarded-For
# and PHP sees it as REMOTE_ADDR.
ARG PHP_VERSION=8.4
FROM wordpress:php${PHP_VERSION}-apache
RUN echo 'opcache.revalidate_freq=0' > /usr/local/etc/php/conf.d/zz-lab.ini \
 && a2enmod vhost_alias rewrite remoteip \
 && echo 'ServerName lab' >> /etc/apache2/apache2.conf \
 && sed -i 's/^Listen 80$/Listen 18099/' /etc/apache2/ports.conf \
 && printf '<VirtualHost *:18099>\n ServerName lab.test\n ServerAlias *.lab.test\n UseCanonicalName Off\n VirtualDocumentRoot /sites/%%1\n <Directory /sites>\n  AllowOverride All\n  Require all granted\n  Options FollowSymLinks\n </Directory>\n</VirtualHost>\n' > /etc/apache2/sites-enabled/000-default.conf \
 && curl -sSfL -o /usr/local/bin/wp https://github.com/wp-cli/wp-cli/releases/download/v3.0.1/wp-cli-3.0.1.phar \
 && echo '9fa301a5a49818abc77f5a0c70656978487cefc53150c1abc3ac2562d733a161  /usr/local/bin/wp' | sha256sum -c - \
 && chmod +x /usr/local/bin/wp
ENTRYPOINT ["apache2-foreground"]
