# Jet

Jet is DNS for Cave: a message codec, parsers for `/etc/resolv.conf` and
`/etc/hosts`, and an asynchronous stub resolver on the
[Basalt](https://github.com/cl0vek/basalt) runtime that runs any number of lookups at once on one
thread. It is written entirely in Cave; Basalt is its only dependency.

It has four layers, usable apart:

| Layer | What you get |
| --- | --- |
| Codec | Messages to and from wire form (RFC 1035, 3596, 6891, 2782, 3597, 8659, 9460): header, questions, records, EDNS, name compression, typed RDATA for A, AAAA, NS, CNAME, PTR, MX, TXT, SOA, SRV, CAA, SVCB and HTTPS, every other type kept raw, and text in dig's format. No sockets |
| Configuration | `resolv.conf` read as glibc reads it; a hosts file with forward and reverse lookups |
| Transaction | One lookup as a state machine that does no I/O: it says what to send where and when to give up, and is fed the replies. Retries across servers, truncation to TCP, the search list and ndots, CNAME chasing, reply checking, negative answers and a TTL cache that is told the time |
| Resolver | Transactions on Basalt: UDP and TCP sockets, timers, many lookups in flight, the outcome of each handed back as a step of the program's own event loop |

Cave has no closures, so there are no callbacks. The program asks for a
lookup, gets an id, and later gets that id back from `jet::next`:

```cave
use basalt::Runtime
use jet::Resolver

fn addresses_of(res: &mut Resolver, rt: &mut Runtime) {
    let id = jet::lookup_str(res, rt, "example.com", jet::type_a())
    while true {
        match jet::next(res, rt) {
            Resolved(done) => {
                match jet::take(res, done) {
                    Some(answer) => {
                        var text: bytes = seq_new()
                        jet::answer_text(&answer, &mut text)
                        print(&text)
                    }
                    None => { }
                }
            }
            Other(event) => { }
            Done => { break }
        }
    }
}
```

## Using it

Jet needs Basalt beside it. In a `quarry.manifest`, give both:

```text
entry:src/main.cave
dep:jet=../jet/src
dep:basalt=../basalt/src
```

and build with `quarry build`, or pass the same to the compiler:

```sh
cave build src/main.cave --dep jet=../jet/src --dep basalt=../basalt/src -o main
```

The codec, the parsers and the transaction work anywhere Cave does. The
resolver needs Linux with glibc on a little-endian 64-bit machine; see
[Limits](#limits).

## Names

Names travel in wire form: a `bytes` holding length-prefixed labels and a
final zero byte, never compressed. `name_parse` reads presentation text
(`www.example.com`, with or without the final dot, `\.` and `\DDD`
escapes); `name_text` writes it back, with the final dot and with escapes
where they are needed. Comparison ignores ASCII case.

```cave
use std::Result

fn main() -> i32 {
    match jet::name_parse_str("Mail.Example.COM") {
        Ok(name) => {
            var text: bytes = seq_new()
            jet::name_text(&name, &mut text)
            print(&text)
            match jet::name_parse_str("example.com.") {
                Ok(zone) => {
                    if jet::name_is_subdomain(&name, &zone) {
                        print("under example.com")
                    }
                }
                Err(e) => { }
            }
        }
        Err(e) => {
            print(&jet::error_text(e))
            return 1
        }
    }
    match jet::name_parse_str("a..b") {
        Ok(name) => { }
        Err(e) => { print(&jet::error_text(e)) }
    }
    return 0
}
```

prints

```text
Mail.Example.COM.
under example.com
empty label
```

Internationalised names are out of scope: Jet does not apply IDNA, so a
name such as `bücher.example` must be given in its `xn--` form.

## Messages

A `Message` has a `Header`, `questions`, `answers`, `authority`,
`additional` and `edns` (the OPT record, taken out of the additional
section). `decode` reads one, `encode` writes one with name compression,
and `message_text` prints one in dig's layout:

```cave
use std::Result

fn main() -> i32 {
    var name: bytes = seq_new()
    match jet::name_parse_str("example.com") {
        Ok(n) => { name = n }
        Err(e) => { return 1 }
    }
    // A reply as a server might send it, made by hand.
    var r = jet::query_new(&name, jet::type_mx(), jet::class_in(), 4660, true, 1232)
    r.header.qr = true
    r.header.ra = true
    match jet::name_parse_str("mail.example.com") {
        Ok(mx) => {
            let data = jet::rdata_mx(10, &mx)
            push(r.answers, jet::record_new(&name, jet::type_mx(), jet::class_in(), 3600, &data))
        }
        Err(e) => { return 1 }
    }
    match jet::encode(&r) {
        Ok(wire) => {
            match jet::decode(&wire) {
                Ok(m) => {
                    var out: bytes = seq_new()
                    jet::message_text(&m, &mut out)
                    print(&out)
                }
                Err(e) => { print(&jet::error_text(e)) }
            }
        }
        Err(e) => { print(&jet::error_text(e)) }
    }
    return 0
}
```

prints

```text
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version: 0, flags:; udp: 1232

;; QUESTION SECTION:
;example.com.		IN	MX

;; ANSWER SECTION:
example.com.	3600	IN	MX	10 mail.example.com.

```

A record keeps its RDATA as uncompressed wire bytes, so a decoded message
re-encodes to the same bytes and records compare with `std::bytes_eq`.
`rdata` gives the typed view:

```cave
use jet::Record
use jet::Rdata

fn show(r: &Record) {
    var t: bytes = seq_new()
    match jet::rdata(r) {
        A(address) => { jet::ip_text(&address, &mut t) }
        Aaaa(address) => { jet::ip_text(&address, &mut t) }
        Mx(preference, exchange) => { jet::name_text(&exchange, &mut t) }
        Txt(strings) => {
            for s in &strings {
                std::append_bytes(&mut t, s)
            }
        }
        _ => { jet::rdata_text(r.rtype, r.rclass, &r.rdata, &mut t) }
    }
    print(&t)
}

fn main() -> i32 {
    let a = jet::ip_parse_str("192.0.2.1")
    match a {
        Some(address) => {
            var name: bytes = seq_new()
            match jet::name_parse_str("host.example") {
                Ok(n) => { name = n }
                Err(e) => { return 1 }
            }
            show(&jet::record_new(&name, jet::type_a(), jet::class_in(), 60, &address))
        }
        None => { return 1 }
    }
    return 0
}
```

The variants of `Rdata` are `A`, `Aaaa`, `Name` (NS, CNAME, PTR and the
old mailbox types MB, MG, MR, MD, MF), `Mx`, `Txt`, `Soa`, `Srv`, `Caa`,
`Svcb` (SVCB and HTTPS, with their `SvcParam`s), `Minfo`, `Unknown` (any
other type, raw) and `Invalid` (RDATA of a known type that does not parse;
`decode` has already refused that, so it is only seen for records built by
hand).

### What decoding refuses

`decode` returns an `Error` rather than a message for: data that ends
early (`Short`), a compression pointer that does not point strictly
backwards, whose target overlaps the name that points to it, or that is
the 17th in a chain (`BadPointer`), label types 64 and 128 (`BadLabelType`),
a name over 255 bytes (`NameTooLong`), RDATA of a known type whose length
does not match its content (`BadRdata(type)`), more than one OPT record or
one outside the additional section, with a non-root owner or with
malformed options (`BadOpt`),
and bytes after the last record (`TrailingData`). The pointer rules are
dnspython's, and bound the work per name, so decoding takes time linear in
the message size whatever the input.

`encode` refuses a name or label too long, a TXT string over 255 bytes,
and a message over 65535 bytes (`TooLarge`).

### Text

The text forms follow dig and dnspython: names with `\.`, `\"` and `\DDD`
escapes, TXT and CAA values quoted with non-printable bytes as `\DDD`,
IPv6 addresses in RFC 5952 form, types and classes without a mnemonic as
`TYPE65280` and `CLASS3` with RFC 3597's `\# LEN HEX` for their RDATA, and
SVCB parameters as dnspython writes them (every value quoted:
`port="443"`; dig leaves most unquoted).

## Configuration

`parse_resolv_conf` reads resolv.conf text the way glibc does (up to three
`nameserver`s; `search` and `domain`, the last one winning; `options
ndots: timeout: attempts: rotate use-vc edns0`). `system_config` reads
`/etc/resolv.conf`. Every field of the resulting `Config` can be changed:

```cave
use jet::Config

fn main() -> i32 {
    let text = std::bytes_from_str("nameserver 192.0.2.53\nnameserver 2001:db8::53\nsearch corp.example example\noptions ndots:2 timeout:1 attempts:3 rotate\n")
    var c = jet::parse_resolv_conf(&text)
    c.cache_size = 0
    var out: bytes = seq_new()
    for i in 0..len(c.servers) {
        jet::ip_text(&c.servers[i], &mut out)
        push(out, ' ')
    }
    for d in &c.search {
        jet::name_text(d, &mut out)
        push(out, ' ')
    }
    std::append_i64_decimal(&mut out, c.ndots as i64)
    push(out, ' ')
    std::append_i64_decimal(&mut out, c.timeout_ms)
    print(&out)

    // The names a lookup of "db" will try, in order.
    let names = jet::search_names(&c, &std::bytes_from_str("db"), true)
    for n in &names {
        var t: bytes = seq_new()
        jet::name_text(n, &mut t)
        print(&t)
    }
    return 0
}
```

prints

```text
192.0.2.53 2001:db8::53 corp.example. example. 2 1000
db.corp.example.
db.example.
db.
```

Hosts files are read with `hosts_parse` or `system_hosts`:

```cave
fn main() -> i32 {
    let h = jet::hosts_parse(&std::bytes_from_str("127.0.0.1 localhost\n192.0.2.10 build.example build  # CI\n2001:db8::10 build.example\n"))
    var found: [bytes] = seq_new()
    let n = jet::hosts_lookup(&h, &std::bytes_from_str("Build.Example"), 0, &mut found)
    for a in &found {
        var t: bytes = seq_new()
        jet::ip_text(a, &mut t)
        print(&t)
    }
    var name: bytes = seq_new()
    match jet::ip_parse_str("192.0.2.10") {
        Some(a) => {
            if jet::hosts_reverse(&h, &a, &mut name) {
                print(&name)
            }
        }
        None => { }
    }
    return 0
}
```

prints

```text
192.0.2.10
2001:db8::10
build.example
```

The resolver does not read the hosts file itself; a program that wants
`getaddrinfo`'s order asks the hosts file first, as the `hostsget` example
does.

## The resolver

`new_resolver(config)` makes a `Resolver`; `lookup`, `lookup_str` and
`lookup_with` start lookups and return their ids at once; `next` (or
`poll`, with a time limit) runs the Basalt runtime and returns a `Step`:

- `Resolved(id)`: that lookup is finished; `take(res, id)` gives its
  `Answer`, once.
- `Other(event)`: a Basalt event that is not the resolver's (the
  program's own timers, streams, listeners). `next` replaces
  `basalt::next` in a program that uses both.
- `Done`: nothing is left to wait for.

A complete program that looks up the addresses of two names at once and
prints them as they arrive (it sends real queries to the servers in
`/etc/resolv.conf`):

```cave
use basalt::Runtime
use jet::Resolver

fn main() -> i32 {
    match basalt::new_runtime() {
        Ok(r) => {
            var rt = r
            var res = jet::new_resolver(jet::system_config())
            let ids = [jet::lookup_str(&mut res, &mut rt, "example.com", jet::type_a()), jet::lookup_str(&mut res, &mut rt, "example.com", jet::type_aaaa())]
            var left = 2
            while left > 0 {
                match jet::next(&mut res, &mut rt) {
                    Resolved(id) => {
                        left = left - 1
                        match jet::take(&mut res, id) {
                            Some(answer) => {
                                var line: bytes = seq_new()
                                std::append_str(&mut line, &jet::status_text(answer.status))
                                var addresses: [bytes] = seq_new()
                                let n = jet::answer_addresses(&answer, &mut addresses)
                                for a in &addresses {
                                    push(line, ' ')
                                    jet::ip_text(a, &mut line)
                                }
                                print(&line)
                            }
                            None => { }
                        }
                    }
                    Other(event) => { }
                    Done => { left = 0 }
                }
            }
            basalt::shutdown(&mut rt)
            return 0
        }
        Err(e) => { return 1 }
    }
}
```

An `Answer` holds the `status`, the `qname` that gave it (after the search
list), the `canonical` name after CNAMEs, the `records` of the asked type,
the CNAME `chain`, a `ttl` (the smallest of the records and the chain, or
the SOA's for a negative answer, RFC 2308), the last `response` in wire
form, and which `server` answered, over `tcp` or not, after how many
`queries`, or `from_cache`.

### What a lookup does

- **Search list.** A name with a final dot is asked as it is. One with at
  least `ndots` dots is asked as it is, then under each search domain; one
  with fewer, under each search domain and then as it is. `NXDOMAIN`,
  `SERVFAIL` and `REFUSED` move on to the next candidate; a timeout or
  unreachable servers end the lookup. When every candidate fails, a
  "no records" outcome is preferred to a failure, and a failure to the
  first `NXDOMAIN`, as glibc does.
- **Servers and retries.** Each query goes to one server; on a timeout,
  `SERVFAIL`, `REFUSED`, a malformed TCP reply or a socket error it goes to
  the next, for `attempts` rounds over all servers. `rotate` starts each
  lookup at the next server.
- **Transport.** UDP first, from a new socket with a kernel-chosen source
  port for every query; a truncated reply (TC) is asked again over TCP of
  the same server. `tcp_only` uses TCP from the start. EDNS advertises
  `udp_size` (1232 by default); a `FORMERR`, `NOTIMP` or `BADVERS` reply
  to a query with EDNS is asked again without it.
- **Checking replies.** Query ids come from the system's random source
  (`crypto::random_bytes`). A UDP datagram is ignored unless it has the query's
  id, is a response, has opcode QUERY and repeats the question (name
  compared without case); one that does not decode is ignored too, so a
  forged datagram cannot end a lookup early. The UDP socket is connected,
  so the kernel drops datagrams from other addresses and ports.
- **CNAMEs.** The chain in the answer section is followed from the asked
  name, in any order, to the records of the asked type. When it stops
  part-way without an SOA saying the target has no such records, the
  target is asked for in turn, up to 8 times; a loop ends as "no records".
  `exact_options` switches chasing (and the search list and the cache) off.
- **Negative answers.** `NXDOMAIN` and "no records" (NOERROR with an empty
  answer) carry the TTL of the SOA in the authority section, capped by its
  minimum field.
- **Cache.** Positive and negative outcomes are kept for their TTL, at
  most `max_ttl` and `max_negative_ttl` seconds, `cache_size` entries in
  all, with TTLs counted down when served. A TTL with the top bit set is
  read as 0 (RFC 2181).

### Driving it yourself

The `Transaction` underneath does no I/O, so it can be tested without a
network or driven by another runtime. `tx_start`, `tx_reply`,
`tx_timeout` and `tx_failed` return an `Action`: `Send` (send `tx.query`
to server `tx.server`, over TCP when `tx.tcp`, and wait until
`tx.deadline`), `Wait` or `Finished` (take the `Answer` with `tx_take`).
Time is whatever the caller passes, in milliseconds.

```cave
use jet::Transaction
use jet::Cache
use jet::Message

fn main() -> i32 {
    var c = jet::default_config()
    let ok = jet::config_add_server_str(&mut c, "192.0.2.53", 53)
    var cache = jet::cache_new(100, 86400, 3600)
    var tx = jet::transaction_new(&c, &std::bytes_from_str("example.com"), jet::type_a(), jet::default_options(), 0)
    let first = jet::tx_start(&mut tx, &mut cache, 0)

    // Pretend the server answered 30 ms later.
    var reply = jet::message_new()
    reply.header.id = tx.id
    reply.header.qr = true
    reply.header.ra = true
    push(reply.questions, jet::Question { name: std::clone_bytes(&tx.qname), qtype: jet::type_a(), qclass: jet::class_in() })
    match jet::ip_parse_str("192.0.2.1") {
        Some(a) => { push(reply.answers, jet::record_new(&tx.qname, jet::type_a(), jet::class_in(), 300, &a)) }
        None => { return 1 }
    }
    match jet::encode(&reply) {
        Ok(wire) => {
            let next = jet::tx_reply(&mut tx, &mut cache, &wire, 30)
            match jet::tx_take(&mut tx) {
                Some(answer) => {
                    var text: bytes = seq_new()
                    jet::answer_text(&answer, &mut text)
                    print(&text)
                }
                None => { return 1 }
            }
        }
        Err(e) => { return 1 }
    }
    // A minute later the same lookup comes from the cache.
    var again = jet::transaction_new(&c, &std::bytes_from_str("EXAMPLE.com"), jet::type_a(), jet::default_options(), 0)
    let at_once = jet::tx_start(&mut again, &mut cache, 60000)
    match jet::tx_take(&mut again) {
        Some(answer) => {
            var text: bytes = seq_new()
            jet::answer_text(&answer, &mut text)
            print(&text)
        }
        None => { return 1 }
    }
    return 0
}
```

prints

```text
;; found: example.com. A, ttl 300
example.com.	300	IN	A	192.0.2.1

;; found: EXAMPLE.com. A, ttl 240, from cache
example.com.	240	IN	A	192.0.2.1

```

## Function reference

### Names and addresses

| Function | Does |
| --- | --- |
| `name_parse(text)`, `name_parse_str(text)` | Presentation text to a wire-form name |
| `name_text(name, out)` | A name to text, with the final dot |
| `name_root()` | The root name |
| `name_eq(a, b)`, `name_lower(name)` | Compare without ASCII case; lower-case copy |
| `name_label_count(name)`, `name_is_subdomain(name, parent)`, `name_concat(relative, origin)` | Name arithmetic |
| `ip_parse(text)`, `ip_parse_str(text)` | IPv4 or IPv6 text to 4 or 16 bytes |
| `ip_text(addr, out)` | Bytes to text (RFC 5952 for IPv6) |
| `reverse_name(addr)` | `in-addr.arpa` or `ip6.arpa` name for a PTR lookup |

### Messages

| Function | Does |
| --- | --- |
| `decode(wire)` | Wire bytes to a `Message`, or an `Error` |
| `encode(m)`, `encode_with(m, compress)` | A `Message` to wire bytes |
| `message_new()`, `header_new()`, `query_new(name, qtype, qclass, id, recurse, udp_size)` | Make messages |
| `edns_none()`, `edns_new(udp_size)`, `edns_do(e)` | EDNS settings |
| `record_new(name, rtype, rclass, ttl, rdata)`, `record_clone(r)` | Make records |
| `rcode(m)` | The full response code, EDNS bits included |
| `rdata(r)` | The typed view of a record's RDATA |
| `record_address(r, out)`, `record_target(r, out)` | The address of A/AAAA; the name a CNAME, NS, PTR, MX, SRV, SVCB or HTTPS points to |
| `rdata_for_name`, `rdata_mx`, `rdata_txt`, `rdata_soa`, `rdata_srv`, `rdata_caa`, `rdata_svcb` | Build RDATA |
| `message_text`, `record_text`, `question_text`, `rdata_text` | dig-style text |
| `type_text`, `type_parse`, `class_text`, `class_parse`, `rcode_text`, `opcode_text` | Mnemonics |
| `error_text(e)` | An `Error` in words |
| `type_a()` … `type_caa()`, `class_in()`, `rcode_noerror()` … `rcode_refused()` | Constants |

### Configuration and hosts

| Function | Does |
| --- | --- |
| `default_config()`, `config_clone(c)` | A `Config` with no server and glibc's defaults |
| `config_add_server(c, address, port)`, `config_add_server_str`, `config_add_search(c, domain)` | Edit a `Config` |
| `parse_resolv_conf(text)`, `load_resolv_conf(path)`, `system_config()` | Read resolv.conf |
| `hosts_parse(text)`, `hosts_load(path)`, `system_hosts()` | Read a hosts file |
| `hosts_lookup(h, name, family, out)`, `hosts_canonical(h, name, out)`, `hosts_reverse(h, addr, out)` | Look a name or address up |

### Lookups

| Function | Does |
| --- | --- |
| `new_resolver(config)` | A `Resolver` |
| `lookup(res, rt, name, qtype)`, `lookup_str`, `lookup_with(..., opts)` | Start a lookup; returns its id |
| `next(res, rt)`, `poll(res, rt, max_wait_ms)` | The next `Step` |
| `take(res, id)` | The `Answer` of a finished lookup, once |
| `cancel(res, rt, id)`, `cancel_all(res, rt)` | Abandon lookups |
| `pending(res)`, `resolver_stats(res)`, `resolver_cache_clear(res)`, `is_lookup_token(token)` | Bookkeeping |
| `default_options()`, `exact_options()` | Per-lookup `Options` |
| `status_text(s)`, `status_found(s)` | `Status` helpers |
| `answer_addresses(a, out)`, `answer_text(a, out)`, `answer_clone(a)` | `Answer` helpers |
| `search_names(c, text, search)` | The names a lookup tries |
| `transaction_new`, `transaction_empty`, `tx_start`, `tx_reply`, `tx_timeout`, `tx_failed`, `tx_take`, `action_is_wait` | The state machine |
| `cache_new`, `cache_get`, `cache_put`, `cache_len`, `cache_clear` | The TTL cache |

`Status` is one of `Found`, `NxDomain`, `NoData`, `ServFail`, `Refused`,
`Timeout`, `Unreachable` (every server refused the connection or the
socket failed), `BadResponse` (every reply was malformed or had an
unexpected rcode), `BadName`, `NoServers` and `Failed` (the system refused a socket
or random numbers).

## Errors

Codec functions return `Result<_, Error>`; `error_text` says what went
wrong. Lookups never fail as calls: the outcome, good or bad, is the
`Answer`'s `status`. Nothing in Jet traps on any input: every byte string
decodes to a message or an `Error`, every text parses or is refused.

## Examples

Two programs under `examples/`, each built with
`quarry build --manifest examples/NAME/quarry.manifest`:

| Example | What it shows |
| --- | --- |
| `jdig` | `jdig [@SERVER] [-p PORT] [+tcp] [+norec] [+noedns] NAME [TYPE]` or `jdig -x ADDRESS`: one query, the response printed as dig prints it |
| `hostsget` | `hostsget NAME...` or `hostsget -x ADDRESS...`: the hosts file first, then A and AAAA lookups for every name at once, like `getent ahosts` |

## Tests

```sh
cave test tests/jet_test.cave --dep jet=src --dep basalt=../basalt/src
```

runs 265 tests: names and escapes, decoding and its refusals, encoding
byte for byte against messages made by dnspython, compression, every
typed RDATA and its text, addresses, resolv.conf and hosts parsing, the
cache, 63 tests of the transaction (retries, truncation, search,
CNAMEs, negative answers, validation), 18 of the resolver on Basalt
against a DNS-over-TCP server in the same runtime (300 lookups at once,
cancellation, timeouts, refused connections), and fuzzing (random bytes,
mutated messages, random names, addresses, configuration text and reply
sequences) that checks nothing traps and what decodes re-encodes to the
same message.

Outside the test file, Jet was checked against independent
implementations:

- **dnspython 2.9.** 10,000 random messages made by Jet were decoded by
  dnspython and printed the same, record for record; 10,000 made by
  dnspython were decoded by Jet, printed the same and re-encoded to
  dnspython's exact bytes; 40,000 mutated messages were given to both, and
  every difference in what they accept falls into a known class (types
  dnspython parses that Jet keeps raw, and the reverse; dnspython's RFC
  2136 rules for UPDATE; RRsets that dnspython merges). 20,000 random name
  texts parse to the same wire form and print the same text, except that
  dnspython reads an empty text as the root and Jet refuses it.
- **A scripted fake server** (UDP and TCP) that drops queries, truncates,
  answers with wrong ids, wrong questions, garbage, trailing bytes, from
  another port, late, with SERVFAIL, REFUSED, FORMERR to EDNS, CNAME
  chains and loops, or closes TCP connections: 33 scenarios, including
  1000 UDP and 300 TCP lookups at once.
- **dig and getent**, for public names only: `jdig` gives the same answer
  sections as dig for example.com A, AAAA, MX, NS, TXT, SOA, HTTPS and
  CAA; `hostsget` gives the same addresses as `getent ahosts`.

## Limits

- **UDP needs glibc.** Cave's standard library has no UDP, so Jet makes
  UDP sockets with libc's `socket` and `connect`, the latter through
  glibc's `__connect` alias (declaring `connect` itself clashes with the
  prototype the standard library's C shim includes). The `sockaddr` is
  built by hand for little-endian 64-bit Linux. TCP goes through Basalt.
- **Connecting does not wait.** TCP sockets are connected without
  blocking; a refused or failed connection shows up as the stream closing,
  and counts as an unreachable server.
- **One resolver per runtime**, and a program sharing the runtime must use
  Basalt tokens below 2^52: lookup ids are the tokens of the resolver's
  sockets and timers, tagged with bit 52.
- **resolv.conf**: `LOCALDOMAIN`, `RES_OPTIONS` and the host name's domain
  are not consulted; IPv6 scopes must be numeric (`%2`, not `%eth0`); at
  most three servers, as glibc.
- **No hosts file in lookups**: the resolver only asks DNS servers.
- **No DNSSEC validation** (the DO and AD/CD bits can be set and read), no
  TSIG, no DNS over TLS or HTTPS, no zone transfers, no IDNA.
- Types beyond the typed list are printed in RFC 3597's generic form,
  where dig and dnspython may know a friendlier one. Classes without a
  mnemonic print as `CLASS0`, where dnspython says `RESERVED0`.
- `Record.ttl` keeps the wire value; TTLs with the top bit set count as 0
  only in `Answer.ttl` and the cache.
- Struct fields are public in Cave. Treat the fields of `Resolver`,
  `Transaction` (other than those `Send` asks to read) and `Cache` as
  private.

## License

MIT or Apache-2.0, at your option.
