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

## Setting one up

`keystub init` finds connection strings in `.env` by their scheme (`postgres://`, `postgresql://`, `mysql://`, `mariadb://`, `mongodb://`, `mongodb+srv://`, `redis://`, `rediss://`), whatever the variable is called, as long as it ends in `_URL`, `_URI` or `_DSN`. Each is saved for that environment alone and linked; a variable other than the service's own (`PG_URL` for Postgres, say) is kept with the saved string, so the box gets the name the code reads. An environment links one database of each kind.

Each one is then tested from the gateway, where every connection will come from: `POST /db/check` with the environment token and `{"database": id}` makes the gateway get the database from the edge, as a tunnel would, and sign in once. The answer says where it stopped:

| `stage` | Meaning |
| --- | --- |
| `resolve` | The host name doesn't resolve. |
| `connect` | Nothing answered: often a firewall or an IP allow-list. |
| `private` | A private address, which the gateway doesn't reach. |
| `tls` | TLS was needed, refused or couldn't be verified. |
| `auth` | The user or password was turned down. |
| `database` | The database named doesn't exist, or the user can't use it. |
| `protocol` | Not that kind of server, or an option Keystub doesn't speak. |

The control plane adds a `hint` (where to allow the gateway in Supabase, Neon, Atlas, RDS…); `keystub init` prints it, and `keystub doctor` tests each linked database again.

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

With a running `keystub agent`, `keystub run --token X` sets only the variables of databases in X's own catalog: the agent tunnels with its own token, so a narrower token mustn't get the agent's other databases.

Each connection to that port becomes a `CONNECT <id>.db.keystub:<port>` to the gateway over TLS, with the token in `Proxy-Authorization`, and the bytes pass through unchanged. The agent takes a database only with an `https://` gateway, a known protocol, and a variable ending in `_URL`, `_URI` or `_DSN` that isn't `KEYSTUB_*` or a built-in service's.

## At the gateway

For a database tunnel the gateway checks the token as for any CONNECT, then asks the edge for the database (`POST /gateway/db`, body `{"database": "<id>"}`). The edge answers only for the token's own environment, after the same checks a proxied request gets, with the real connection string. The gateway keeps it in memory for that one connection. With the token rechecks (every `CheckTTL`), the gateway asks again for each database with tunnels open; if the edge now refuses the token or the database (unlinked, a limit reached), those tunnels close.

It then speaks the database's protocol (`internal/dbproxy`):

- **Postgres**: answers SSL and GSS requests with no, reads the startup message (protocol 3.0 only; others get a FATAL), signs in with SCRAM-SHA-256, MD5 or a clear-text password (see below), passes the client's other startup parameters on (not `_pq_.*` protocol extensions), and tells the client it is signed in. If the connection string names no database, the client's is used. Cancel requests are passed on. Replication connections are refused.
- **MySQL**: sends its own handshake (no TLS, no `LOCAL INFILE`), signs in with `mysql_native_password` or `caching_sha2_password`, and forwards the server's OK. `COM_CHANGE_USER` and replication commands are refused.
- **MongoDB**: connects to the primary, signs in with SCRAM, and passes messages; the client's own sign-in attempts and compression are refused.
- **Redis**: sends `AUTH` and `SELECT`, then passes commands; the client's `AUTH`, `HELLO … AUTH`, `MIGRATE` and `RESET` are refused, in their reply's place. Those commands are read whole, so one with over 64 arguments or 64 KB closes the connection. Inline commands with a quote or backslash are refused (`-ERR keystub: quoted inline commands aren't supported; use RESP`): Redis would unquote them.

TLS to the database follows the connection string (`sslmode`, `ssl-mode`, `tls`, `rediss://`, `mongodb+srv://`), as the database's own client would, with the same defaults (`sslmode=prefer`, `ssl-mode=PREFERRED`: TLS if offered, unverified).

The password itself goes only to a server whose certificate was checked, since anyone on the path could otherwise pose as the database and read it:

- Postgres asking for a clear-text password needs `sslmode=verify-ca` or `verify-full`; otherwise the sign-in fails with "use sslmode=verify-full so Keystub can check it's the real server". SCRAM and MD5 work in any mode.
- MySQL `caching_sha2_password` full authentication (a user's first sign-in since the server started, or after its cache was flushed) sends the password over TLS only with `ssl-mode=VERIFY_CA` or `VERIFY_IDENTITY`. Without TLS (`ssl-mode=DISABLED`, or a server that offers none), it encrypts it to the server's RSA key only if the connection string opts in with `get-server-public-key=true` (or `allowPublicKeyRetrieval=true`), as the server's key is fetched unverified. Otherwise the sign-in fails naming these options; over unverified TLS only `VERIFY_IDENTITY` helps. Fast authentication and `mysql_native_password` work in any mode. The gateway never connects to private addresses, so a database must be reachable from the internet; one that only accepts listed IPs must list the gateway's.

## The statement log

Each statement the client sends (Postgres `Query` and `Parse`, MySQL `COM_QUERY` and `COM_STMT_PREPARE`, MongoDB commands, Redis commands) is logged with its time and kind, clipped to 8 KB. The gateway sends them to the edge in batches (`POST /gateway/db/log`, at most 200 per call and about 900 KB, every 2 seconds); a batch the edge can't take is dropped and counted in the next one, so a slow edge never holds up a query. Statements waiting for the edge are bounded per connection (5,000) and across the gateway (64 MB of text); past either they are counted as dropped, not queued. Password literals are replaced with `'…'` before logging: `PASSWORD '…'`, `IDENTIFIED BY '…'`, MongoDB's `pwd`, and Redis `AUTH` arguments. Other literals are kept.

## Not covered

- Read-only enforcement: use a read-only database role. The gateway doesn't rewrite or refuse statements.
- Databases on private networks (a VPC, a VPN, a laptop's Docker), for now.
- Postgres GSSAPI and SSPI, MySQL `sha256_password`, MongoDB X.509 and LDAP sign-in.
- SASLprep isn't applied to passwords for SCRAM (Postgres and MongoDB): a password with non-ASCII characters may fail to sign in.
- The agent's loopback database ports take connections from any process on that box, like a local database would: anything running there can use the databases the agent's token reaches.
