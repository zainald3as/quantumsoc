\# QuantumSOC – PQC Testbed Setup



\## 1. Start the lab

```bash

cd /c/dev/quantumsoc

vagrant up

vagrant ssh

docker start 97d4bbaea314

docker exec -it 97d4bbaea314 bash

```



\## 2. Load the custom OpenSSL 3.3.8-dev + oqs-provider

(Saved in \~/.bashrc inside the container)

```bash

export PATH=/opt/oqs-provider/.local/bin:$PATH

export LD\_LIBRARY\_PATH=/opt/oqs-provider/.local/lib64:/opt/oqs-provider/.local/lib

export OPENSSL\_MODULES=/opt/oqs-provider/\_build/lib

cd /opt/oqs-provider

openssl version   # must say 3.3.8-dev

```



\## 3. Generate certificates

```bash

openssl req -x509 -newkey mldsa65 -nodes -keyout mldsa65\_srv.key -out mldsa65\_srv.crt -days 365 -subj "/CN=qsoc-server" -provider default -provider oqsprovider

openssl req -x509 -newkey rsa:2048 -nodes -keyout rsa\_srv.key -out rsa\_srv.crt -days 365 -subj "/CN=qsoc-server" -provider default

```



\## 4. Handshake tests (server in one window, client in another)

| Config | Server | Client |

|---|---|---|

| Post-quantum | `openssl s\_server -accept 4433 -cert mldsa65\_srv.crt -key mldsa65\_srv.key -tls1\_3 -groups mlkem768 -provider default -provider oqsprovider` | `openssl s\_client -connect 127.0.0.1:4433 -tls1\_3 -groups mlkem768 -brief -provider default -provider oqsprovider` |

| Hybrid | same server with `-groups X25519MLKEM768` | same client with `-groups X25519MLKEM768` |

| Classical | `openssl s\_server -accept 4433 -cert rsa\_srv.crt -key rsa\_srv.key -tls1\_3 -groups x25519 -provider default` | `openssl s\_client -connect 127.0.0.1:4433 -tls1\_3 -groups x25519 -brief -provider default` |



\## 5. Known issues

\- `unable to load provider oqsprovider` → you're using the system OpenSSL. Re-run the exports in step 2.

\- `No store loader found` → add `-provider default` to the command.

\- `Address already in use` → `pkill -9 -f s\_server`

\- Don't paste commands into Git Bash; it corrupts them. Type them or disable bracketed paste: `bind 'set enable-bracketed-paste off'`

