# Encrypted logins for the Omega Strain ports

The native ports (PC, Vita) use TLS for their whole session. PS2 clients are not affected: they keep the SCE-RT listener,
its messages and its own encryption, and `original_port` works as before.

`omega_server` does not contain TLS code. A TLS program on the same machine (nginx here; stunnel also works) holds the
public port and passes the plain bytes to the port listener on 127.0.0.1.

## Server settings

```
port=10080              # the port listener, on 127.0.0.1 when port_behind_tls=1
port_behind_tls=1       # only the TLS program may connect, and it must name each player's address
port_public=10443       # the TLS program's port, which the login response gives to a port client
```

- With `port_behind_tls=1` the listener ignores `bind` and uses 127.0.0.1. Every connection must start with a PROXY
  protocol line (version 1). A connection without it is closed, so nobody can reach this listener in clear by mistake.
- The player's address comes from that line. Bans, login limits and `max_conns_per_ip` keep working for each player.
- With `port_behind_tls=0` (the default) nothing changes from before.

## nginx

The stream module must be there (`libnginx-mod-stream` on Ubuntu). In the main context, not inside `http`:

```
stream {
    server {
        listen PUBLIC_BIND:10443 ssl;
        ssl_certificate     /etc/omega_server/port.crt;
        ssl_certificate_key /etc/omega_server/port.key;
        ssl_protocols       TLSv1.2 TLSv1.3;
        proxy_pass          127.0.0.1:10080;
        proxy_protocol      on;
        proxy_timeout       1h;
    }
}
```

`proxy_timeout` must be longer than a player can sit in the lobby without sending anything.

## The certificate and its fingerprint

The port does not use certificate authorities. It checks the server's public key against a fingerprint in the player's
settings (`online.server_key`), so a self-signed certificate is enough. Make it once:

```
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 -subj /CN=omega -keyout port.key -out port.crt
openssl x509 -in port.crt -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256
```

The second line prints the fingerprint (64 hex digits). Give it to the players with the address. A new certificate for the
**same key** keeps the fingerprint; a new key needs a new fingerprint in every player's settings. Keep `port.key` private
and out of git.

## What a port does

- With a fingerprint it speaks TLS 1.2 or 1.3 and sends nothing, not even its Hello, before the server has proved the key.
- Without one it connects only to 127.0.0.0/8, for tests. To any other address it refuses and says why.
- There is no fallback to clear text and no setting that allows it.
- Inside TLS nothing changes: Hello with the platform (PC 1, Vita 2), then the original's messages.

The in-level relay (UDP) and the web pages are separate and are not covered by this.
