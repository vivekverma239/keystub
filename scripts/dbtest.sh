#!/bin/sh
# Starts throwaway Postgres, MySQL, MongoDB and Redis containers with
# passwords and prints the KEYSTUB_TEST_* connection strings the dbproxy
# tests read. Stop them with: scripts/dbtest.sh stop
set -eu
P=keystub-dbtest
if [ "${1:-}" = stop ]; then
  docker rm -f $P-pg $P-my $P-mongo $P-redis >/dev/null 2>&1 || true
  exit 0
fi
docker rm -f $P-pg $P-my $P-mongo $P-redis >/dev/null 2>&1 || true
docker run -d --name $P-pg -e POSTGRES_PASSWORD=pgsecret -e POSTGRES_USER=app -e POSTGRES_DB=main -p 127.0.0.1::5432 postgres:17 >/dev/null
docker run -d --name $P-my -e MYSQL_ROOT_PASSWORD=rootsecret -e MYSQL_USER=app -e MYSQL_PASSWORD=mysecret -e MYSQL_DATABASE=main -p 127.0.0.1::3306 mysql:8.4 >/dev/null
docker run -d --name $P-mongo -e MONGO_INITDB_ROOT_USERNAME=app -e MONGO_INITDB_ROOT_PASSWORD=mongosecret -p 127.0.0.1::27017 mongo:8 >/dev/null
docker run -d --name $P-redis -p 127.0.0.1::6379 redis:7 redis-server --requirepass redissecret >/dev/null
port() { docker port "$1" "$2" | head -1 | sed 's/.*://'; }
echo "export KEYSTUB_TEST_POSTGRES='postgres://app:pgsecret@127.0.0.1:$(port $P-pg 5432)/main'"
echo "export KEYSTUB_TEST_MYSQL='mysql://app:mysecret@127.0.0.1:$(port $P-my 3306)/main'"
echo "export KEYSTUB_TEST_MONGODB='mongodb://app:mongosecret@127.0.0.1:$(port $P-mongo 27017)/main?authSource=admin'"
echo "export KEYSTUB_TEST_REDIS='redis://default:redissecret@127.0.0.1:$(port $P-redis 6379)/0'"
