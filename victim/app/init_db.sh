#!/bin/sh
mkdir -p /var/www/data /var/www/html/docs && echo "Shipping policy: 3 to 5 days" > /var/www/html/docs/shipping.txt
sqlite3 /var/www/data/shop.db "CREATE TABLE products(name TEXT, price REAL); INSERT INTO products VALUES ('Laptop',899),('Mouse',19),('Monitor',229);
CREATE TABLE users(username TEXT, password_hash TEXT); INSERT INTO users VALUES ('admin','5f4dcc3b5aa765d61d8327deb882cf99');"
chown -R www-data:www-data /var/www/data
