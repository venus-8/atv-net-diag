#ifndef AtvNetDiag_Bridging_Header_h
#define AtvNetDiag_Bridging_Header_h

// malloc'd "host port\n" lines. NULL if res_ninit fails. Caller frees.
char *atv_resolver_lines(void);

// Direct DNS query (qtype 1 = A, 28 = AAAA) to one plain server, no system cache.
// malloc'd text: "rc <n>\n" (DNS rcode, -1 = no answer), then "<address> <ttl>\n"
// per record. NULL if the server is not an IP literal or res_ninit fails. Caller frees.
char *atv_dns_query(const char *server, int port, const char *name, int qtype, int timeout_sec);

#endif
