# Design Document: Security Audit & Modernization

## Overview

This design addresses a comprehensive security audit and modernization of Cntlm, an NTLM-authenticating HTTP proxy written in C. The codebase (~15 source files, ~10k LOC) has accumulated security debt across cryptography, memory safety, input validation, network handling, and operational security.

The modernization follows a layered approach: first harden the existing code (memory safety, input validation, build flags), then add new capabilities (TLS upstream, privilege dropping, PAC sandboxing), and finally enforce secure defaults. Each layer builds on the previous, so ordering matters.

### Key Design Decisions

1. **Refactor over rewrite**: Modify existing modules in-place rather than replacing them. The codebase is small enough that targeted fixes are safer than wholesale rewrites.
2. **OpenSSL for TLS**: Use OpenSSL (libssl/libcrypto) for upstream TLS connections. It is the most widely available TLS library on the target platforms (Linux, macOS, Cygwin).
3. **Preserve NTLM protocol compatibility**: The weak algorithms (DES, MD4, MD5) are mandated by the NTLM protocol spec. We cannot remove them, but we can default to NTLMv2 and gate legacy versions behind explicit config.
4. **Property-based testing with theft**: Use [theft](https://github.com/silentbicycle/theft) (a C property-based testing library) for correctness properties, and CUnit or plain C test harnesses for unit tests.

## Architecture

The modernization touches every major module but does not change the fundamental architecture. Cntlm remains a multi-threaded, single-process proxy with a main accept loop dispatching to worker threads.

```mermaid
graph TD
    subgraph "Client Side"
        CL[Client]
    end

    subgraph "Cntlm Proxy"
        LISTEN[Socket Listener<br/>socket.c]
        ACL[ACL Check<br/>acl.c]
        HTTP[HTTP Parser<br/>http.c]
        AUTH[NTLM Auth<br/>ntlm.c + auth.c]
        CRYPTO[Crypto Primitives<br/>xcrypt.c]
        FWD[Forward Module<br/>forward.c]
        DIRECT[Direct Module<br/>direct.c]
        PAC[PAC Engine<br/>pac.c + duktape/]
        CONFIG[Config Parser<br/>config.c]
        PROXY[Proxy Core<br/>proxy.c]
        LOG[Logging<br/>syslog wrapper]
        PRIV[Privilege Mgmt<br/>main.c]
    end

    subgraph "Upstream"
        UP[Upstream Proxy<br/>TLS optional]
    end

    CL -->|TCP| LISTEN
    LISTEN --> ACL
    ACL -->|allow| HTTP
    HTTP --> PROXY
    PROXY --> AUTH
    AUTH --> CRYPTO
    PROXY --> FWD
    PROXY --> DIRECT
    PROXY --> PAC
    FWD -->|TLS/TCP| UP
    CONFIG -.->|startup| PROXY
    PRIV -.->|startup| PROXY
    LOG -.-> PROXY
```

### Module Change Summary

| Module | Changes |
|--------|---------|
| `xcrypt.c/h` | Add constant-time comparison function |
| `ntlm.c/h` | Default to NTLMv2, gate LM/NTLMv1 behind config flags |
| `auth.c/h` | Use `compat_memset_s` before free, add credential mutex |
| `http.c/h` | Input validation (methods, versions, header limits, null bytes) |
| `config.c/h` | Permission checks, null byte rejection, password redaction, new directives |
| `acl.c/h` | IPv6 support, CIDR range validation |
| `socket.c/h` | Buffer realloc cap, TCP_NODELAY, SO_KEEPALIVE |
| `pac.c/h` | Sandboxed heap, execution timeout, parameterized calls |
| `forward.c/h` | TLS upstream via OpenSSL |
| `proxy.c/h` | Connection limits, idle timeout, privilege drop |
| `main.c` | Privilege drop, chroot, no_new_privs, secure defaults |
| `Makefile` | Hardened flags, sanitizer targets, static analysis target |
| `duktape/` | Update or patch to latest stable |

## Components and Interfaces

### 1. Cryptographic Hardening (`xcrypt.c/h`, `ntlm.c/h`)

**New function**:
```c
// xcrypt.h
// Constant-time memory comparison to prevent timing side-channels.
// Returns 0 if equal, non-zero otherwise.
extern int ct_memcmp(const void *a, const void *b, size_t len);
```

**Modified behavior in `ntlm.c`**:
- `ntlm_response()` checks `creds->hashntlm2`, `creds->hashnt`, `creds->hashlm` flags. The default `new_auth()` already sets `hashntlm2=1, hashnt=0, hashlm=0`. No code change needed in `new_auth()` — the change is in config parsing to warn when legacy flags are enabled.

**Config integration**:
- New config directive `Auth` accepting values: `NTLMv2` (default), `NTLM`, `LM`. When `NTLM` or `LM` is set, log a `LOG_WARNING`.

### 2. TLS Upstream Support (`forward.c/h`, new `tls.c/h`)

New module `tls.c/h` wrapping OpenSSL:

```c
// tls.h
#ifndef _TLS_H
#define _TLS_H

#include <openssl/ssl.h>

typedef struct tls_ctx_s *tls_ctx_t;

// Initialize global TLS context. Call once at startup.
// min_version: e.g. TLS1_2_VERSION
// ca_path: custom CA file path, or NULL for system default
// Returns 1 on success, 0 on failure.
extern int tls_init(int min_version, const char *ca_path);

// Wrap an existing connected socket fd in TLS.
// Returns SSL* on success, NULL on failure (logs reason).
extern SSL *tls_connect(int fd, const char *hostname);

// Read/write wrappers over SSL.
extern int tls_read(SSL *ssl, void *buf, int len);
extern int tls_write(SSL *ssl, const void *buf, int len);

// Shutdown and free SSL connection.
extern void tls_close(SSL *ssl);

// Cleanup global context.
extern void tls_cleanup(void);

#endif
```

**Integration**: `forward_request()` and `forward_tunnel()` call `tls_connect()` after `so_connect()` when the upstream proxy URL scheme is `https` or when the `ProxyTLS` config directive is set.

### 3. Memory Safety Hardening

**`http.c` changes**:
- `headers_recv()`: Validate `Content-Length` is non-negative and within `length_t` range. Reject values that fail `strtoll` parsing or are negative.
- `headers_recv()`: Enforce configurable `MAX_HEADER_SIZE` (default 64 KiB). Track cumulative header bytes; return error if exceeded.
- Validate HTTP method against whitelist. Validate HTTP version matches `HTTP/1.[01]` or `ICY`.
- Reject headers containing null bytes or control characters (0x00-0x1F except `\r\n`).

**`socket.c` changes**:
- `so_recvln()`: Cap realloc growth at `MAX_LINE_SIZE` (e.g., 128 KiB). Return error if limit reached.

**Global changes**:
- Audit all `sprintf` → `snprintf`, `strcpy` → `strlcpy`, `strcat` → `strlcat`. The codebase already uses `strlcpy`/`strlcat` in many places; complete the migration.
- All `malloc`/`realloc`/`calloc` return values checked. `zmalloc()` already calls `exit()` on failure — change to `syslog(LOG_ERR, ...)` + graceful return where possible.

### 4. Input Validation (`http.c`, `config.c`, `acl.c`)

**HTTP method whitelist**:
```c
static const char *valid_methods[] = {
    "GET", "POST", "PUT", "DELETE", "HEAD",
    "OPTIONS", "CONNECT", "PATCH", "TRACE", NULL
};
```

**Config null byte check**: In `config_open()`, reject lines containing `\0` before the line terminator.

**ACL IPv6**: Extend `network_t` to hold `struct in6_addr` and a family field. Modify `acl_add()` and `acl_check()` to handle `AF_INET6`.

### 5. PAC Engine Sandboxing (`pac.c`)

- Replace `duk_create_heap_default()` with `duk_create_heap()` using a custom allocator that tracks total allocation and fails when exceeding `PAC_MAX_HEAP` (default 8 MiB).
- Add an execution timeout via Duktape's `duk_safe_call()` with an interrupt callback checking elapsed time against `PAC_MAX_EXEC_MS` (default 5000 ms).
- Replace `duk_push_sprintf` + `duk_eval` in `pac_find_proxy()` with `duk_get_global_string` + `duk_push_string` + `duk_call` to prevent injection.
- Validate PAC file size before evaluation against `PAC_MAX_FILE_SIZE` (default 1 MiB).

### 6. Network Security (`socket.c`, `proxy.c`, `acl.c`)

- `so_connect()`: Set `TCP_NODELAY` after successful connect.
- `so_listen()`: Already sets `SO_REUSEADDR`. Add `SO_KEEPALIVE` on accepted connections.
- `proxy.c`: Add `max_connections` counter protected by `connection_mtx`. Reject new connections when at limit (default 512). Add idle timeout via `select()`/`poll()` timeout on tunnel connections (default 300s).
- Default bind to loopback: `so_resolv_wildcard()` with `gateway=0` by default.

### 7. Build System Hardening (`Makefile`)

Release build flags additions:
```makefile
CFLAGS  += -fstack-protector-strong
CFLAGS  += -fPIE
CFLAGS  += -fno-strict-overflow -fwrapv
CFLAGS  += -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2
LDFLAGS += -pie -Wl,-z,relro,-z,now
```

New targets:
```makefile
analyze:
	$(CC) --analyze $(CFLAGS) *.c

sanitize: CFLAGS += -fsanitize=address,undefined -fno-omit-frame-pointer -g
sanitize: $(NAME)

ci: CFLAGS += -Werror
ci: $(NAME)
```

### 8. Privilege Management (`main.c`)

Post-initialization sequence in `main()`:
1. Bind listening sockets (may need root for ports < 1024)
2. `chroot(chroot_dir)` if configured
3. `setgid(gid)` + `setuid(uid)` to drop to unprivileged user
4. `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` on Linux
5. If any step fails, `syslog(LOG_ERR, ...)` and `exit(1)`

Config directives: `RunAs <user>`, `ChrootDir <path>`.

### 9. Logging (`utils.c`, all modules)

**Log sanitization function**:
```c
// Escape control characters and newlines in log output
extern char *log_sanitize(const char *input);
```

**Log levels**: Map to syslog priorities. New config directive `LogLevel` accepting `error`, `warning`, `info`, `debug`. The existing `debug` global becomes the bottom of this hierarchy.

**Credential suppression**: When `debug == 0`, `dump_auth()` and any hash-printing code paths are gated.

### 10. Thread Safety (`globals.h`, `auth.c`, `pac.c`)

- Add `pthread_rwlock_t g_creds_lock` for `g_creds` access.
- `pac.c`: Add `pthread_mutex_t pac_mtx` around all `pac_ctx` operations.
- Existing `threads_mtx` and `connection_mtx` are already declared; audit all access sites to ensure they are held.

### 11. Configuration Security (`config.c`)

- `config_open()`: `stat()` the file, check `st_mode & 077 == 0` (owner-only). Log `LOG_WARNING` if too open.
- When running as root, check `st_uid == geteuid()`.
- New directive `PasswordEnv <VARNAME>` to read password from environment.
- Mask passwords in debug output: replace `printf("...%s...", value)` with redacted form when key matches `Password*` or `Pass*`.

## Data Models

### Existing Structures (Modified)

```c
// acl.h - Extended for IPv6
typedef struct {
    sa_family_t family;          // AF_INET or AF_INET6
    union {
        struct in_addr  ip4;
        struct in6_addr ip6;
    } addr;
    int mask;                    // 0-32 for IPv4, 0-128 for IPv6
} network_t;

// auth.h - No structural changes, but all free paths
// must call compat_memset_s on passntlm2, passnt, passlm fields.
```

### New Structures

```c
// tls.h - TLS context (opaque, internal to tls.c)
struct tls_ctx_s {
    SSL_CTX *ssl_ctx;
    int min_version;
};

// pac.c - PAC heap tracker (internal)
typedef struct {
    size_t current;
    size_t limit;       // PAC_MAX_HEAP
} pac_heap_tracker_t;
```

### Configuration Directives (New)

| Directive | Type | Default | Description |
|-----------|------|---------|-------------|
| `Auth` | enum | `NTLMv2` | Authentication method: `NTLMv2`, `NTLM`, `LM` |
| `ProxyTLS` | bool | `yes` | Require TLS for upstream proxy |
| `TLSMinVersion` | string | `1.2` | Minimum TLS version |
| `TLSCACert` | path | system | Custom CA certificate path |
| `MaxHeaderSize` | int | `65536` | Maximum HTTP header size in bytes |
| `MaxConnections` | int | `512` | Maximum concurrent connections |
| `IdleTimeout` | int | `300` | Idle connection timeout in seconds |
| `RunAs` | string | none | Unprivileged user to drop to |
| `ChrootDir` | path | none | Chroot directory |
| `PasswordEnv` | string | none | Environment variable containing password |
| `LogLevel` | enum | `info` | Log verbosity: `error`, `warning`, `info`, `debug` |
| `PACMaxHeap` | int | `8388608` | PAC engine max heap bytes |
| `PACMaxExecTime` | int | `5000` | PAC script max execution ms |
| `PACMaxFileSize` | int | `1048576` | PAC file max size bytes |


## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system — essentially, a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

### Property 1: Constant-time comparison equivalence

*For any* two byte arrays `a` and `b` of the same length, `ct_memcmp(a, b, len) == 0` if and only if `memcmp(a, b, len) == 0`. The function must agree with `memcmp` on equality/inequality for all inputs while executing in constant time.

**Validates: Requirements 2.5**

### Property 2: Credential zeroing on cleanup

*For any* `auth_s` struct populated with random data in the `passlm`, `passnt`, and `passntlm2` fields, after calling the credential cleanup/free path, all bytes in those fields must be zero.

**Validates: Requirements 2.6, 4.8**

### Property 3: Content-Length validation

*For any* string, the Content-Length parser should accept it if and only if it represents a non-negative integer within the range `[0, LLONG_MAX]`. Strings containing non-digit characters (other than leading whitespace), negative values, or values exceeding `length_t` range must be rejected.

**Validates: Requirements 4.1**

### Property 4: Maximum header size enforcement

*For any* sequence of HTTP headers with total size exceeding the configured `MaxHeaderSize`, `headers_recv()` must reject the request. For any sequence within the limit, it must accept (assuming well-formed headers).

**Validates: Requirements 4.2**

### Property 5: Buffer reallocation cap in so_recvln

*For any* input stream of length `n` bytes containing no newline character, the buffer allocated by `so_recvln()` must never exceed `MAX_LINE_SIZE` bytes. When the cap is reached, the function must return an error rather than continuing to grow the buffer.

**Validates: Requirements 4.3**

### Property 6: Config string safe copy

*For any* configuration value string of length `n` and destination buffer of size `m`, the copy operation must write at most `m` bytes (including null terminator) and must always null-terminate the result. No write beyond the buffer boundary may occur.

**Validates: Requirements 4.4**

### Property 7: HTTP method whitelist validation

*For any* string, the HTTP method validator must return true if and only if the string exactly matches one of: `GET`, `POST`, `PUT`, `DELETE`, `HEAD`, `OPTIONS`, `CONNECT`, `PATCH`, `TRACE`. All other strings must be rejected, and the parser must return a 400 error response.

**Validates: Requirements 5.1, 5.6**

### Property 8: HTTP version string validation

*For any* string, the HTTP version validator must return true if and only if the string exactly matches `HTTP/1.0` or `HTTP/1.1`. All other strings (including `HTTP/2.0`, empty strings, partial matches) must be rejected.

**Validates: Requirements 5.2, 5.6**

### Property 9: Header control character rejection

*For any* byte string containing a byte in the range `0x00-0x1F` (excluding `0x0D` CR and `0x0A` LF), the header validation function must reject it. Strings containing only printable ASCII characters plus CR/LF must be accepted.

**Validates: Requirements 5.3, 5.6**

### Property 10: Config null byte rejection

*For any* configuration line containing a null byte (`0x00`) before the line terminator, `config_open()` must skip or reject that line. The null byte must not cause truncation that silently changes the parsed value.

**Validates: Requirements 5.4**

### Property 11: CIDR mask range validation

*For any* integer `m` and address family `f`, `acl_add()` must accept the mask value if and only if `0 <= m <= 32` when `f == AF_INET`, or `0 <= m <= 128` when `f == AF_INET6`. All other values must be rejected with an error log.

**Validates: Requirements 5.5**

### Property 12: PAC injection safety

*For any* URL string and hostname string (including strings containing `"`, `\`, `;`, newlines, and other JavaScript-special characters), calling `pac_find_proxy(url, host)` must not execute arbitrary JavaScript code beyond the `FindProxyForURL` invocation. The function must use parameterized Duktape API calls, not string interpolation.

**Validates: Requirements 5.7, 6.6**

### Property 13: PAC file size limit enforcement

*For any* PAC file content of size `n` bytes, if `n > PAC_MAX_FILE_SIZE`, then `pac_parse_file()` and `pac_parse_string()` must reject the content and return 0. If `n <= PAC_MAX_FILE_SIZE`, the content must be accepted for evaluation.

**Validates: Requirements 6.4**

### Property 14: Maximum connections enforcement

*For any* number of concurrent connection attempts `n`, if `n > MaxConnections`, the proxy must reject connections beyond the limit. The count of active connections must never exceed `MaxConnections`.

**Validates: Requirements 7.5**

### Property 15: Log output sanitization

*For any* input string, the `log_sanitize()` function's output must not contain any raw control characters (bytes `0x00-0x1F` and `0x7F`) except for space (`0x20`). All control characters in the input must be escaped or stripped in the output. The output must preserve all printable ASCII characters from the input.

**Validates: Requirements 11.5**

### Property 16: Config file permission validation

*For any* file permission mode `m`, the config permission check must warn if and only if `m & 077 != 0` (i.e., the file is readable/writable by group or others). Mode `0600` must pass without warning; modes like `0644`, `0666`, `0755` must trigger a warning.

**Validates: Requirements 13.1**

### Property 17: Password redaction in diagnostic output

*For any* configuration key-value pair where the key matches a password-related pattern (`Password`, `PassLM`, `PassNT`, `PassNTLMv2`), the diagnostic/debug output must not contain the raw value. The output must contain a redacted placeholder (e.g., `***`) instead.

**Validates: Requirements 13.4**

## Error Handling

### Strategy

All error handling follows a consistent pattern: detect → log → respond → recover.

| Error Category | Detection | Response | Recovery |
|---|---|---|---|
| Allocation failure | `malloc`/`realloc` returns NULL | `syslog(LOG_ERR, ...)` | Abort current operation, close client connection, continue serving |
| HTTP parse error | Validation functions return error codes | Send 400/502 response to client, log reason | Close connection, thread returns to pool |
| TLS handshake failure | OpenSSL error codes | Log upstream address + error string | Close socket, return 502 to client |
| Config parse error | Validation checks in `config_open()` | `syslog(LOG_ERR, ...)` with file path and line number | Skip invalid directive, continue parsing |
| ACL validation error | Range checks in `acl_add()` | `syslog(LOG_ERR, ...)` | Skip invalid rule, continue |
| PAC timeout/OOM | Duktape interrupt callback / custom allocator | `syslog(LOG_WARNING, ...)`, terminate evaluation | Return NULL (no proxy), fall back to DIRECT |
| Privilege drop failure | `setuid`/`setgid`/`chroot` return -1 | `syslog(LOG_ERR, ...)` | `exit(1)` — refuse to run |
| Lock acquisition failure | `pthread_mutex_lock` returns non-zero | `syslog(LOG_ERR, ...)` | Abort current operation, do not modify shared state |

### Credential Handling on Error

When any operation involving credentials fails mid-way, the error path must zero all credential buffers before returning. This applies to `http_parse_basic()`, `ntlm_response()`, and any function that temporarily holds plaintext or hashed passwords.

### Graceful Degradation

- If TLS initialization fails at startup (e.g., OpenSSL not available), log a warning and disable TLS upstream. Do not prevent startup.
- If PAC engine initialization fails, disable PAC support and log. Proxy continues with static proxy configuration.
- If privilege dropping is configured but fails, the process must exit. This is the one case where graceful degradation is not acceptable.

## Testing Strategy

### Dual Testing Approach

This project uses both unit tests and property-based tests. They are complementary:

- **Unit tests** verify specific examples, edge cases, integration points, and error conditions. Written using a lightweight C test harness (e.g., [greatest](https://github.com/silentbicycle/greatest) or plain `assert`-based test runners).
- **Property-based tests** verify universal properties across randomly generated inputs. Written using [theft](https://github.com/silentbicycle/theft), a C property-based testing library.

### Property-Based Testing Configuration

- Library: **theft** (C, header-only, no external dependencies)
- Each property test runs a minimum of **100 iterations** (configured via `theft_config.trials`)
- Each property test is tagged with a comment referencing the design property:
  ```c
  /* Feature: security-audit-modernization, Property 1: Constant-time comparison equivalence */
  ```
- Each correctness property from this design document is implemented by a **single** property-based test function
- Test generators produce random byte arrays, strings, integers, and structs as needed

### Test Organization

```
tests/
├── test_crypto.c        # Properties 1, 2 (ct_memcmp, credential zeroing)
├── test_http_parse.c    # Properties 3, 4, 7, 8, 9 (Content-Length, headers, methods, versions, control chars)
├── test_socket.c        # Property 5 (buffer realloc cap)
├── test_config.c        # Properties 6, 10, 16, 17 (safe copy, null bytes, permissions, redaction)
├── test_acl.c           # Property 11 (CIDR mask validation)
├── test_pac.c           # Properties 12, 13 (injection safety, file size limit)
├── test_proxy.c         # Property 14 (max connections)
├── test_log.c           # Property 15 (log sanitization)
├── test_tls.c           # Unit tests for TLS integration (examples only)
├── test_privilege.c     # Unit tests for privilege drop (examples only)
└── test_defaults.c      # Unit tests for secure defaults (examples only)
```

### Unit Test Coverage

Unit tests (non-property) cover:
- **Secure defaults** (Req 14): Verify default values for auth flags, bind address, header size, connection limit, idle timeout
- **TLS integration** (Req 3): Test with mock/self-signed certs for handshake success, cert validation failure, minimum version enforcement
- **PAC sandboxing** (Req 6): Test infinite loop timeout, memory exhaustion, filesystem access denial
- **Privilege management** (Req 10): Test privilege drop with invalid user, chroot with invalid path
- **Logging** (Req 11): Test auth failure log format, ACL denial log format, TLS failure log format, config error log format
- **Thread safety** (Req 12): Stress test concurrent PAC calls
- **Config security** (Req 13): Test permission check, owner check, env var password reading, unrecognized directive warning
- **Build flags** (Req 9): Static checks that Makefile contains required flags (can be shell-based test)

### Build Integration

```makefile
test: $(TEST_OBJS)
	@echo "Running tests..."
	@./run_tests

test-property: $(PROP_TEST_OBJS)
	@echo "Running property-based tests..."
	@./run_property_tests

test-all: test test-property
```

### Coverage Target

≥95% statement/branch coverage on all new and modified business logic code, measured with `gcov` (enabled via `--coverage` flag already present in the Makefile's `COVERAGE=1` mode).
