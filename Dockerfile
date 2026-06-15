FROM php:8.1-apache

# Install required system packages and PHP extensions
RUN apt-get update && apt-get install -y \
    libzip-dev \
    zip \
    unzip \
    git \
    default-jre \
    && docker-php-ext-install pdo pdo_mysql zip

# Enable Apache mod_rewrite for nice URLs and security headers
RUN a2enmod rewrite headers

# Set ServerName to suppress warnings
RUN echo "ServerName localhost" >> /etc/apache2/apache2.conf

# Copy application files
COPY . /var/www/html/

# Decode base64 cinematic images back to binary JPEGs
RUN if [ -f /var/www/html/assets/img/hero_8k.jpg.base64 ]; then base64 -d /var/www/html/assets/img/hero_8k.jpg.base64 > /var/www/html/assets/img/hero_8k.jpg && rm /var/www/html/assets/img/hero_8k.jpg.base64; fi \
    && if [ -f /var/www/html/assets/img/threat_8k.jpg.base64 ]; then base64 -d /var/www/html/assets/img/threat_8k.jpg.base64 > /var/www/html/assets/img/threat_8k.jpg && rm /var/www/html/assets/img/threat_8k.jpg.base64; fi \
    && if [ -f /var/www/html/assets/img/identity_8k.jpg.base64 ]; then base64 -d /var/www/html/assets/img/identity_8k.jpg.base64 > /var/www/html/assets/img/identity_8k.jpg && rm /var/www/html/assets/img/identity_8k.jpg.base64; fi

# Set correct permissions
RUN chown -R www-data:www-data /var/www/html \
    && chmod -R 755 /var/www/html

# Expose port 80
EXPOSE 80

# Start Apache in the foreground
CMD ["apache2-foreground"]
