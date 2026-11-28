# QuantumSOC: detect silent post-quantum downgrades
# Rule: the client OFFERED a post-quantum group, but the server NEGOTIATED a classical one.
@load base/protocols/ssl
@load base/frameworks/notice

module QSOC;

export {
    redef enum Notice::Type += { PQC_Downgrade };
    ## TLS named-group codes for ML-KEM and hybrid ML-KEM (IANA / RFC 10024)
    const pqc_groups: set[count] = { 0x0200, 0x0201, 0x0202, 0x11EB, 0x11EC, 0x11ED } &redef;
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
    }

event connection_state_remove(c: connection) &priority=-10
    {
    delete offered_pqc[c$uid];
    }
