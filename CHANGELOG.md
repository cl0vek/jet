# Changelog

## 0.1.0

First release.

- Message codec: header, questions, records, EDNS (RFC 6891), name
  compression on encode, pointer checks on decode (strictly backwards, no
  overlap, at most 16), typed RDATA for A, AAAA, NS, CNAME, PTR, MX, TXT,
  SOA, SRV, CAA, SVCB and HTTPS (plus the RFC 1035 mailbox types), every
  other type kept raw (RFC 3597), and dig-style text.
- Names in wire form with presentation parsing and printing (escapes),
  case-insensitive comparison; IPv4 and IPv6 addresses; reverse names.
- `resolv.conf` and hosts file parsers.
- A resolver state machine with no I/O: retries across servers, TC to TCP,
  EDNS fallback, search list and ndots, CNAME chasing, reply validation,
  negative answers with the SOA TTL, a TTL cache driven by the caller's
  clock.
- An asynchronous stub resolver on Basalt, UDP and TCP, many lookups at
  once; examples `jdig` and `hostsget`.
