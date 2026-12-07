---
title: Databases
summary: How a box reaches Postgres, MySQL, MongoDB and Redis without the password, and how each statement is logged.
---

# Databases

A database's connection string holds its password, so handing it to a box would put the password where the agent runs. Instead the box gets a connection string with no password, pointing at a port on its own loopback, and the gateway signs in for it.

```
command ──(no password)──▶ keystub agent ──CONNECT <id>.db.keystub (token, TLS)──▶ gateway ──(real credentials, TLS)──▶ database
           127.0.0.1:<port>                                                        │
                                                                                   └─ POST /gateway/db      the database, per connection
                                                                                      POST /gateway/db/log  each statement
```

## On the box

The edge's catalog (`GET /catalog`) lists the token's databases and the gateway:

```json
{"databases": [{"id": "postgres", "name": "Postgres", "protocol": "postgres", "variable": "DATABASE_URL", "database": "app"}],
 "gateway": "https://proxy.keystub.app"}
```

`keystub run --token …` (and `keystub agent`) listens on a loopback port per database and sets its variable, replacing any value the environment had:

| Protocol | Variable the command gets |
| --- | --- |
| postgres | `postgres://keystub@127.0.0.1:<port>/<db>?sslmode=disable` |
| mysql | `mysql://keystub@127.0.0.1:<port>/<db>` |
| mongodb | `mongodb://127.0.0.1:<port>/<db>?directConnection=true` |
| redis | `redis://127.0.0.1:<port>` |

Each connection to that port becomes a `CONNECT <id>.db.keystub:<port>` to the gateway over TLS, with the token in `Proxy-Authorization`, and the bytes pass through unchanged. The agent takes a database only with an `https://` gateway, a known protocol, and a variable ending in `_URL`, `_URI` or `_DSN` that isn't `KEYSTUB_*` or a built-in service's.

## At the gateway

For a database tunnel the gateway checks the token as for any CONNECT, then asks the edge for the database (`POST /gateway/db`, body `{"database": "<id>"}`). The edge answers only for the token's own environment, after the same checks a proxied request gets, with the real connection string. The gateway keeps it in memory for that one connection.

It then speaks the database's protocol (`internal/dbproxy`):

- **Postgres**: answers SSL and GSS requests with no, reads the startup message, signs in with SCRAM-SHA-256, MD5 or (over TLS only) a clear-text password, passes the client's other startup parameters on, and tells the client it is signed in. Cancel requests are passed on. Replication connections are refused.
- **MySQL**: sends its own handshake (no TLS, no `LOCAL INFILE`), signs in with `mysql_native_password` or `caching_sha2_password` (RSA when there is no TLS), and forwards the server's OK. `COM_CHANGE_USER` and replication commands are refused.
- **MongoDB**: connects to the primary, signs in with SCRAM, and passes messages; the client's own sign-in attempts and compression are refused.
- **Redis**: sends `AUTH` and `SELECT`, then passes commands; the client's `AUTH` is refused.

TLS to the database follows the connection string (`sslmode`, `ssl-mode`, `tls`, `rediss://`, `mongodb+srv://`), as the database's own client would. The gateway never connects to private addresses, so a database must be reachable from the internet; one that only accepts listed IPs must list the gateway's.

## The statement log

Each statement the client sends (Postgres `Query` and `Parse`, MySQL `COM_QUERY` and `COM_STMT_PREPARE`, MongoDB commands, Redis commands) is logged with its time and kind, clipped to 8 KB. The gateway sends them to the edge in batches (`POST /gateway/db/log`, at most 200 per call, every 2 seconds); a batch the edge can't take is dropped and counted, so a slow edge never holds up a query. Values of Redis `AUTH` arguments are never logged.

## Not covered

- Read-only enforcement: use a read-only database role. The gateway doesn't rewrite or refuse statements.
- Databases on private networks (a VPC, a VPN, a laptop's Docker), for now.
- Postgres GSSAPI and SSPI, MySQL `sha256_password`, MongoDB X.509 and LDAP sign-in.
