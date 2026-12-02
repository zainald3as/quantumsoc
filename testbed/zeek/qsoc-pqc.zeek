# QuantumSOC: detect silent post-quantum downgrades (TLS and SSH)
# Rule: the client OFFERED a post-quantum key exchange, but the server NEGOTIATED a classical one.
@load base/protocols/ssl
@load base/protocols/ssh
@load base/frameworks/notice

module QSOC;

export {
    redef enum Notice::Type += { PQC_Downgrade, SSH_PQC_Downgrade };
    ## TLS named-group codes for ML-KEM and hybrid ML-KEM (IANA / RFC 10024)
    const pqc_groups: set[count] = { 0x0200, 0x0201, 0x0202, 0x11EB, 0x11EC, 0x11ED } &redef;
    ## SSH post-quantum / hybrid key exchanges (mlkem768x25519-sha256, sntrup761x25519-sha512, ...)
    const pqc_ssh_kex = /mlkem|sntrup/ &redef;
}

# new column in ssl.log: did the client offer PQC?
redef record SSL::Info += {
    client_offered_pqc: bool &log &default=F;
};

# connections (by uid) whose ClientHello offered at least one PQC group
global offered_pqc: set[string];

function mark(c: connection)
    {
    if ( c?$ssl && c$uid in offered_pqc )
        c$ssl$client_offered_pqc = T;
    }

# 1. ClientHello: remember if any offered group is post-quantum
event ssl_extension_elliptic_curves(c: connection, is_client: bool, curves: index_vec)
    {
    if ( ! is_client )
        return;
    for ( i in curves )
        {
        if ( curves[i] in pqc_groups )
            {
            add offered_pqc[c$uid];
            break;
            }
        }
    }

# 2. Handshake completed: offered PQC but negotiated classical -> notice
event ssl_established(c: connection)
    {
    mark(c);
    if ( c$uid !in offered_pqc || ! c?$ssl || ! c$ssl?$curve )
        return;
    if ( /MLKEM/ in c$ssl$curve )
        return;
    NOTICE([$note=PQC_Downgrade, $conn=c,
            $msg=fmt("Client offered post-quantum key exchange but the server negotiated %s", c$ssl$curve),
            $sub=fmt("%s:%s", c$id$resp_h, c$id$resp_p)]);
    }

# 3. Connection ends: record the field, then forget the uid
event connection_state_remove(c: connection)
    {
    mark(c);
    # QUIC / HTTP/3: only the Initial packets (ClientHello, ServerHello) can be decrypted by a
    # passive sensor, so Zeek never sees the handshake finish (established = F) and the
    # ssl_established check above never runs. Decide from the ServerHello's chosen group instead.
    if ( c$uid !in offered_pqc || ! c?$ssl || c$ssl$established || ! c$ssl?$curve )
        return;
    if ( get_port_transport_proto(c$id$resp_p) != udp || /MLKEM/ in c$ssl$curve )
        return;
    NOTICE([$note=PQC_Downgrade, $conn=c,
            $msg=fmt("QUIC client offered post-quantum key exchange but the server selected %s", c$ssl$curve),
            $sub=fmt("%s:%s", c$id$resp_h, c$id$resp_p)]);
    }

event connection_state_remove(c: connection) &priority=-10
    {
    delete offered_pqc[c$uid];
    }

# ---------------------------------------------------------------- SSH
# new column in ssh.log: did the client offer a PQC key exchange?
redef record SSH::Info += {
    client_offered_pqc: bool &log &default=F;
};

global ssh_offered: set[string];
global ssh_noticed: set[string];

# Runs after Zeek's own SSH script (priority 0), which fills in c$ssh$kex_alg
# once both KEXINIT messages (client and server) have been seen.
event ssh_capabilities(c: connection, cookie: string, capabilities: SSH::Capabilities) &priority=-5
    {
    if ( ! capabilities$is_server )
        {
        for ( i in capabilities$kex_algorithms )
            {
            if ( pqc_ssh_kex in capabilities$kex_algorithms[i] )
                {
                add ssh_offered[c$uid];
                break;
                }
            }
        }
    if ( c$uid !in ssh_offered || ! c?$ssh )
        return;
    c$ssh$client_offered_pqc = T;
    if ( ! c$ssh?$kex_alg || c$uid in ssh_noticed || pqc_ssh_kex in c$ssh$kex_alg )
        return;
    add ssh_noticed[c$uid];
    NOTICE([$note=SSH_PQC_Downgrade, $conn=c,
            $msg=fmt("SSH client offered post-quantum key exchange but the server negotiated %s", c$ssh$kex_alg),
            $sub=fmt("%s:%s", c$id$resp_h, c$id$resp_p)]);
    }

event connection_state_remove(c: connection) &priority=-10
    {
    delete ssh_offered[c$uid];
    delete ssh_noticed[c$uid];
    }
