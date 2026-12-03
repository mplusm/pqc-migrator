#!/bin/sh
openssl genrsa -out /etc/ssl/server.key 2048
ssh-keygen -t rsa -b 4096 -f ~/.ssh/deploy -N ""
