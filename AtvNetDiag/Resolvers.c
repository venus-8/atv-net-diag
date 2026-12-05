// Resolver lines for NetworkReport.loadSystemResolvers. Caller frees the buffer.

#include <arpa/inet.h>
#include <arpa/nameser.h>
#include <netdb.h>
#include <netinet/in.h>
#include <resolv.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

// sin_port 0 is the unbound default (NAMESERVER_PORT), not another DNS mode.
static int resolver_port(in_port_t net) {
    int port = (int)ntohs(net);
    return port == 0 ? 53 : port;
}

char *atv_resolver_lines(void) {
    struct __res_state state;
    union res_sockaddr_union servers[32];
    char *buf;
    size_t cap;
    size_t len;
    int count;
    int i;

    memset(&state, 0, sizeof(state));
    if (res_ninit(&state) != 0) {
        return NULL;
    }
    memset(servers, 0, sizeof(servers));
    count = res_getservers(&state, servers, 32);
    res_ndestroy(&state);
    if (count < 0) {
        count = 0;
    }
    if (count > 32) {
        count = 32;
    }

    cap = 64;
    buf = malloc(cap);
    if (buf == NULL) {
        return NULL;
    }
    len = 0;
    buf[0] = '\0';

    for (i = 0; i < count; i++) {
        char host[INET6_ADDRSTRLEN];
        char line[INET6_ADDRSTRLEN + 16];
        int port = 0;
        int wrote;

        host[0] = '\0';
        if (servers[i].sin.sin_family == AF_INET) {
            if (inet_ntop(AF_INET, &servers[i].sin.sin_addr, host, sizeof(host)) == NULL) {
                continue;
            }
            port = resolver_port(servers[i].sin.sin_port);
        } else if (servers[i].sin6.sin6_family == AF_INET6) {
            if (inet_ntop(AF_INET6, &servers[i].sin6.sin6_addr, host, sizeof(host)) == NULL) {
                continue;
            }
            port = resolver_port(servers[i].sin6.sin6_port);
        } else {
            continue;
        }
        wrote = snprintf(line, sizeof(line), "%s %d\n", host, port);
        if (wrote < 0 || (size_t)wrote >= sizeof(line)) {
            continue;
        }
        if (len + (size_t)wrote + 1 > cap) {
            size_t next = cap * 2;
            char *grown;
            while (len + (size_t)wrote + 1 > next) {
                next *= 2;
            }
            grown = realloc(buf, next);
            if (grown == NULL) {
                free(buf);
                return NULL;
            }
            buf = grown;
            cap = next;
        }
        memcpy(buf + len, line, (size_t)wrote);
        len += (size_t)wrote;
        buf[len] = '\0';
    }
    return buf;
}

// Direct query to one plain-DNS server, bypassing the system resolver cache.
// Output (malloc'd, caller frees): first line "rc <n>", then "<address> <ttl>"
// per A/AAAA record of qtype in the answer section. rc is the DNS rcode, -1 for
// no answer / timeout / SERVFAIL (res_nquery reports those only as TRY_AGAIN).
char *atv_dns_query(const char *server, int port, const char *name, int qtype, int timeout_sec) {
    struct __res_state state;
    union res_sockaddr_union target;
    unsigned char answer[1500];
    char *buf;
    size_t cap = 4096;
    size_t len = 0;
    int rc = -1;
    int got;
    ns_msg handle;
    int have_msg = 0;

    memset(&state, 0, sizeof(state));
    memset(&target, 0, sizeof(target));
    if (inet_pton(AF_INET6, server, &target.sin6.sin6_addr) == 1) {
        target.sin6.sin6_family = AF_INET6;
        target.sin6.sin6_len = sizeof(target.sin6);
        target.sin6.sin6_port = htons((uint16_t)port);
    } else if (inet_pton(AF_INET, server, &target.sin.sin_addr) == 1) {
        target.sin.sin_family = AF_INET;
        target.sin.sin_len = sizeof(target.sin);
        target.sin.sin_port = htons((uint16_t)port);
    } else {
        return NULL;
    }
    if (res_ninit(&state) != 0) {
        return NULL;
    }
    res_setservers(&state, &target, 1);
    state.options &= ~(RES_DEFNAMES | RES_DNSRCH);
    state.retrans = timeout_sec;
    state.retry = 1;

    got = res_nquery(&state, name, ns_c_in, qtype, answer, (int)sizeof(answer));
    if (got < 0) {
        rc = (state.res_h_errno == HOST_NOT_FOUND) ? 3 : (state.res_h_errno == NO_DATA ? 0 : -1);
    } else if (ns_initparse(answer, got, &handle) == 0) {
        rc = ns_msg_getflag(handle, ns_f_rcode);
        have_msg = 1;
    }
    res_ndestroy(&state);

    buf = malloc(cap);
    if (buf == NULL) {
        return NULL;
    }
    len = (size_t)snprintf(buf, cap, "rc %d\n", rc);
    if (have_msg) {
        int count = ns_msg_count(handle, ns_s_an);
        int i;
        for (i = 0; i < count; i++) {
            ns_rr rr;
            char text[INET6_ADDRSTRLEN];
            int wrote;
            if (ns_parserr(&handle, ns_s_an, i, &rr) != 0 || ns_rr_type(rr) != qtype) {
                continue;
            }
            if (qtype == ns_t_a && ns_rr_rdlen(rr) == 4) {
                inet_ntop(AF_INET, ns_rr_rdata(rr), text, sizeof(text));
            } else if (qtype == ns_t_aaaa && ns_rr_rdlen(rr) == 16) {
                inet_ntop(AF_INET6, ns_rr_rdata(rr), text, sizeof(text));
            } else {
                continue;
            }
            wrote = snprintf(buf + len, cap - len, "%s %u\n", text, (unsigned)ns_rr_ttl(rr));
            if (wrote < 0 || (size_t)wrote >= cap - len) {
                break;
            }
            len += (size_t)wrote;
        }
    }
    return buf;
}
