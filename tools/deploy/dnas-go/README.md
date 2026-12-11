# Go DNAS companion

The current Azure installation uses [NoTjugotre/dnasrep-go](https://github.com/NoTjugotre/dnasrep-go),
pinned to `cd277e9a8e9d27a7f4f53efd3e498af17dda020f`, with the source-only `hardening.patch` and
`region-fallback.patch`. For upstream code included in the patch context, see [the MIT notice](LICENSE.upstream).
The earlier PHP companion remains available for rollback. Native port clients bypass DNAS;
original PS2 and unpatched PCSX2 clients use this separate service.

## Build and install

From the repository root, with Git, Go and Python available:

```powershell
python tools/deploy/dnas-go/prepare.py --out local/deploy/go-dnas-1
```

The preparer checks out the pinned revision, applies the patch, runs Go tests, and builds a Linux amd64
bundle. Downloaded captures and original certificates stay under ignored `local/`; they are not added
to this repository. The bundle includes upstream license and README files. `--source-checkout PATH`
can use an existing upstream clone. Output must be a fresh directory under `local/`.

Copy the bundle and `install.sh` to the intended Ubuntu VM, then explicitly install:

```sh
sudo sh install.sh /path/to/omega_dnas_go.tar.gz PRIVATE_IPV4
```

This switches `omega_dnas.service` to a dedicated `omega-dnas` user, retaining previous units,
releases and the stopped PHP container. It listens on TCP443 at the private NIC address; Azure
forwards the VM's public endpoint. Its own DNS listener is disabled because `omega_server` owns UDP53.
It runs with `-force-success=fallback`: US captured replies are used when present, and other
requests (for example the PAL and Korean discs) get `success.raw`. Because `omega_server` owns DNS,
dnasrep never sees the `gate1.<region>` lookup; `region-fallback.patch` therefore offers the next
region's certificate (us, jp, eu) to a client that rejected the previous one, and gateways without
their own `success.raw`/`error.raw` use `us-gw`'s. The bundle ships the original us, jp and eu
certificates. Do not replace original certificates merely because their dates have expired: the
legacy client protocol has its own certificate requirements.

## Admin controls

Install the files under `tools/deploy/dnas/` with its `install-control.sh`, and set `dnas_control=1`
in the server config. The web UI exposes status/start/stop/restart through an authenticated, CSRF-checked
action. The game server remains unprivileged with `NoNewPrivileges=true`.

A root-owned Unix socket, accessible only to group `omega`, accepts exactly those four operations for
`omega_dnas.service`. The client and root handler bound request size and execution time; arbitrary
commands and unit names are not accepted. No sudo grant is required.

## Validation and limits

The patch bounds headers, request bodies, TLS records and SSLv2-compatible hellos; rejects ambiguous
HTTP framing; checks short client hellos; and limits connection count and handshake/request time.
Upstream plus added tests pass. The live Azure service also passed an SSLv2-compatible hello,
legacy TLS handshake, raw US response replay and request-derived encrypted response test on 2026-11-03.
This is protocol-level evidence, not a claim that a physical PS2 has completed authentication or gameplay.
The custom legacy TLS implementation has not received a comprehensive security audit.

For **Ratchet & Clank: Up Your Arsenal**, a local test of the unmodified NTSC-U disc (`SCUS-97353`) in PCSX2
on 2026-12-11 observed a lookup of `gate1.us.dnas.playstation.org`, a TCP connection on port 443, and an
SSLv2-format ClientHello advertising TLS 1.0. The probe did not send a handshake response. That confirms the
client's initial framing, not certificate acceptance, DNAS authentication, or selection of a title-specific reply.
The original DNASrep catalog lists UYA in its US capture set; the prepared Go bundle's US files matched that set.
A generic fallback response does not establish that the UYA capture matched.

With the [optional UYA gateway](../uya/README.md) disabled, OpenMedius's Omega Strain listener rejects UYA's
NTSC-U (`10684`) and PAL (`10683`) Application IDs before Medius sign-in. The `openmedius_original_routing` test
checks that isolation on loopback sockets with synthetic messages; it does not exercise retail UYA DNAS.

## Rollback

Stop `omega_dnas`, restore the intended saved unit from `/etc/systemd/system/omega_dnas.service.previous.*`,
run `systemctl daemon-reload`, and start the service. Inspect the selected unit before restoring it:
multiple backups can refer to different Go releases or the PHP wrapper. Keep TCP443 owned by one service.
