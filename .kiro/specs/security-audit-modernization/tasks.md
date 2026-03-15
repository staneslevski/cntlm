# Implementation Plan: Security Audit & Modernization

## Overview

Harden Cntlm through layered security improvements: build system and test infrastructure first, then crypto primitives, module-by-module hardening (memory safety, input validation, network, PAC, TLS), privilege management, logging, thread safety, configuration security, and finally secure defaults. TDD throughout — tests before implementation. Uses theft for property-based tests and greatest for unit tests.

## Tasks

- [ ] 1. Foundation: Build System, Test Infrastructure, and Crypto Primitives

    - [ ] 1.1 Harden Build System
        - [-] 1.1.1 Add security compiler flags to Makefile
            - Replace `-D_FORTIFY_SOURCE=1` with `-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2`
            - Add `-fstack-protector-strong`, `-fPIE`, `-fno-strict-overflow`, `-fwrapv` to release CFLAGS
            - Add `-pie -Wl,-z,relro,-z,now` to LDFLAGS
            - _Requirements: 9.1, 9.2, 9.3, 9.4, 9.5_

        - [~] 1.1.2 Add static analysis and sanitizer targets
            - Add `make analyze` target using `clang --analyze` or `cppcheck`
            - Add `make sanitize` target with `-fsanitize=address,undefined -fno-omit-frame-pointer -g`
            - Add `make ci` target with `-Werror`
            - _Requirements: 9.6, 9.7, 9.8_

    - [ ] 1.2 Set Up Test Infrastructure
        - [~] 1.2.1 Create test directory and harness
            - Add `tests/` directory with theft and greatest headers
            - Create `tests/test_main.c` runner and Makefile `test` / `test-property` / `test-all` targets
            - Wire `--coverage` into test build for gcov
            - _Requirements: Design Testing Strategy_

    - [ ] 1.3 Cryptographic Hardening
        - [~] 1.3.1 Write property test for constant-time comparison (Property 1)
            - **Property 1: Constant-time comparison equivalence**
            - `ct_memcmp(a, b, len) == 0` iff `memcmp(a, b, len) == 0` for all inputs
            - Create `tests/test_crypto.c`
            - **Validates: Requirement 2.5**

        - [~] 1.3.2 Implement `ct_memcmp` in xcrypt.c/h
            - Add constant-time comparison function using XOR accumulator
            - Replace all hash/credential comparisons to use `ct_memcmp`
            - _Requirements: 2.5_

        - [~] 1.3.3 Write property test for credential zeroing (Property 2)
            - **Property 2: Credential zeroing on cleanup**
            - After cleanup, all bytes in `passlm`, `passnt`, `passntlm2` must be zero
            - Add to `tests/test_crypto.c`
            - **Validates: Requirements 2.6, 4.8**

        - [~] 1.3.4 Implement credential zeroing in auth.c
            - Use `compat_memset_s` on `passlm`, `passnt`, `passntlm2` before free in all cleanup paths
            - Audit `http_parse_basic()`, `ntlm_response()` error paths
            - _Requirements: 2.6, 4.8_

        - [~] 1.3.5 Default to NTLMv2 and gate legacy auth
            - Ensure `new_auth()` sets `hashntlm2=1, hashnt=0, hashlm=0`
            - Add `Auth` config directive; log `LOG_WARNING` when `NTLM` or `LM` selected
            - _Requirements: 2.1, 2.2, 2.3, 2.4_

    - [ ] 1.4 Checkpoint
        - Ensure all tests pass, ask the user if questions arise.

- [ ] 2. Memory Safety and Input Validation

    - [ ] 2.1 HTTP Parser Memory Safety
        - [~] 2.1.1 Write property test for Content-Length validation (Property 3)
            - **Property 3: Content-Length validation**
            - Accept iff non-negative integer in `[0, LLONG_MAX]`; reject non-digits, negatives, overflow
            - Create `tests/test_http_parse.c`
            - **Validates: Requirement 4.1**

        - [~] 2.1.2 Implement Content-Length validation in http.c
            - Validate via `strtoll`; reject negative, non-digit, overflow values
            - Return 400 on invalid Content-Length
            - _Requirements: 4.1_

        - [~] 2.1.3 Write property test for max header size enforcement (Property 4)
            - **Property 4: Maximum header size enforcement**
            - Reject when cumulative header bytes exceed `MaxHeaderSize`
            - Add to `tests/test_http_parse.c`
            - **Validates: Requirement 4.2**

        - [~] 2.1.4 Implement max header size limit in http.c
            - Add `MAX_HEADER_SIZE` (default 64 KiB) tracking in `headers_recv()`
            - Return error when exceeded
            - _Requirements: 4.2, 14.4_

    - [ ] 2.2 Socket Buffer Safety
        - [~] 2.2.1 Write property test for buffer realloc cap (Property 5)
            - **Property 5: Buffer reallocation cap in so_recvln**
            - Buffer must never exceed `MAX_LINE_SIZE`; return error at cap
            - Create `tests/test_socket.c`
            - **Validates: Requirement 4.3**

        - [~] 2.2.2 Implement buffer realloc cap in socket.c
            - Cap `so_recvln()` growth at `MAX_LINE_SIZE` (128 KiB)
            - Return error instead of continuing to grow
            - _Requirements: 4.3_

    - [ ] 2.3 Global sprintf/strcpy Migration
        - [~] 2.3.1 Replace all `sprintf` with `snprintf` across codebase
            - Audit every `.c` file; replace with explicit buffer size limits
            - _Requirements: 4.6_

        - [~] 2.3.2 Replace remaining `strcpy`/`strcat` with `strlcpy`/`strlcat`
            - Complete migration for files not yet converted
            - _Requirements: 4.7_

        - [~] 2.3.3 Audit all malloc/realloc/calloc return values
            - Replace `exit()` in `zmalloc()` with `syslog(LOG_ERR)` + graceful return where possible
            - Ensure all allocation sites check for NULL
            - _Requirements: 4.5_

    - [ ] 2.4 Config String Safety
        - [~] 2.4.1 Write property test for config safe copy (Property 6)
            - **Property 6: Config string safe copy**
            - Copy writes at most `m` bytes, always null-terminates, no out-of-bounds
            - Create `tests/test_config.c`
            - **Validates: Requirement 4.4**

        - [~] 2.4.2 Harden config string handling in config.c
            - Validate all string inputs against destination buffer sizes before copying
            - _Requirements: 4.4_

    - [ ] 2.5 HTTP Input Validation
        - [~] 2.5.1 Write property test for HTTP method whitelist (Property 7)
            - **Property 7: HTTP method whitelist validation**
            - Accept iff exact match of GET/POST/PUT/DELETE/HEAD/OPTIONS/CONNECT/PATCH/TRACE
            - Add to `tests/test_http_parse.c`
            - **Validates: Requirements 5.1, 5.6**

        - [~] 2.5.2 Write property test for HTTP version validation (Property 8)
            - **Property 8: HTTP version string validation**
            - Accept iff exactly `HTTP/1.0` or `HTTP/1.1`
            - Add to `tests/test_http_parse.c`
            - **Validates: Requirements 5.2, 5.6**

        - [~] 2.5.3 Write property test for header control char rejection (Property 9)
            - **Property 9: Header control character rejection**
            - Reject any byte `0x00-0x1F` except `0x0D` (CR) and `0x0A` (LF)
            - Add to `tests/test_http_parse.c`
            - **Validates: Requirements 5.3, 5.6**

        - [~] 2.5.4 Implement HTTP method whitelist in http.c
            - Add `valid_methods[]` array; validate in request parsing; return 400 on mismatch
            - _Requirements: 5.1, 5.6_

        - [~] 2.5.5 Implement HTTP version validation in http.c
            - Validate against `HTTP/1.0`, `HTTP/1.1`, `ICY`; return 400 on mismatch
            - _Requirements: 5.2, 5.6_

        - [~] 2.5.6 Implement header null byte and control char rejection in http.c
            - Reject headers containing `0x00-0x1F` (except CR/LF); return 400
            - _Requirements: 5.3_

    - [ ] 2.6 Config and ACL Input Validation
        - [~] 2.6.1 Write property test for config null byte rejection (Property 10)
            - **Property 10: Config null byte rejection**
            - Lines with `\0` before terminator must be skipped/rejected
            - Add to `tests/test_config.c`
            - **Validates: Requirement 5.4**

        - [~] 2.6.2 Implement null byte rejection in config.c
            - In `config_open()`, reject lines containing `\0` before line terminator
            - _Requirements: 5.4_

        - [~] 2.6.3 Write property test for CIDR mask validation (Property 11)
            - **Property 11: CIDR mask range validation**
            - Accept `0-32` for AF_INET, `0-128` for AF_INET6; reject all others
            - Create `tests/test_acl.c`
            - **Validates: Requirement 5.5**

        - [~] 2.6.4 Implement CIDR mask validation in acl.c
            - Validate mask range in `acl_add()`; log error and skip invalid rules
            - _Requirements: 5.5_

    - [ ] 2.7 Checkpoint
        - Ensure all tests pass, ask the user if questions arise.

- [ ] 3. PAC Engine, Network Security, and TLS

    - [ ] 3.1 PAC Engine Sandboxing
        - [~] 3.1.1 Write property test for PAC injection safety (Property 12)
            - **Property 12: PAC injection safety**
            - URLs/hostnames with JS-special chars must not execute arbitrary code
            - Create `tests/test_pac.c`
            - **Validates: Requirements 5.7, 6.6**

        - [~] 3.1.2 Write property test for PAC file size limit (Property 13)
            - **Property 13: PAC file size limit enforcement**
            - Reject if `n > PAC_MAX_FILE_SIZE`; accept if `n <= PAC_MAX_FILE_SIZE`
            - Add to `tests/test_pac.c`
            - **Validates: Requirement 6.4**

        - [~] 3.1.3 Implement PAC heap limit and execution timeout
            - Replace `duk_create_heap_default()` with custom allocator tracking `pac_heap_tracker_t`
            - Add interrupt callback checking elapsed time against `PAC_MAX_EXEC_MS` (default 5000ms)
            - Log violation and terminate evaluation on limit breach
            - _Requirements: 6.1, 6.2, 6.3, 6.5_

        - [~] 3.1.4 Implement parameterized PAC calls and file size validation
            - Replace `duk_eval_string` with `duk_get_global_string` + `duk_push_string` + `duk_call`
            - Add PAC file size check against `PAC_MAX_FILE_SIZE` (default 1 MiB)
            - Sanitize URL/hostname inputs before JS evaluation
            - _Requirements: 5.7, 6.4, 6.6_

    - [ ] 3.2 Network Security Hardening
        - [~] 3.2.1 Add IPv6 ACL support in acl.c/h
            - Extend `network_t` with `sa_family_t family` and `in6_addr` union
            - Modify `acl_add()` and `acl_check()` for AF_INET6
            - _Requirements: 7.1_

        - [~] 3.2.2 Set TCP_NODELAY and SO_KEEPALIVE in socket.c
            - Set `TCP_NODELAY` after `so_connect()`
            - Set `SO_KEEPALIVE` on accepted connections
            - _Requirements: 7.2, 7.3_

        - [~] 3.2.3 Write property test for max connections enforcement (Property 14)
            - **Property 14: Maximum connections enforcement**
            - Active connections must never exceed `MaxConnections`
            - Create `tests/test_proxy.c`
            - **Validates: Requirement 7.5**

        - [~] 3.2.4 Implement connection limits and idle timeout in proxy.c
            - Add `max_connections` counter with `connection_mtx`; reject at limit (default 512)
            - Add idle timeout via `select()`/`poll()` timeout (default 300s)
            - Default bind to loopback (`gateway=0`)
            - _Requirements: 7.4, 7.5, 7.6, 14.1, 14.5, 14.6_

    - [ ] 3.3 TLS Upstream Support
        - [~] 3.3.1 Create tls.c/h module
            - Implement `tls_init()`, `tls_connect()`, `tls_read()`, `tls_write()`, `tls_close()`, `tls_cleanup()`
            - Support configurable min TLS version (default TLS 1.2) and custom CA path
            - Validate certificates against system CAs by default; refuse on validation failure
            - _Requirements: 3.1, 3.2, 3.3, 3.4, 3.5, 3.6_

        - [~] 3.3.2 Integrate TLS into forward.c
            - Call `tls_connect()` after `so_connect()` when upstream scheme is `https` or `ProxyTLS` is set
            - Add `ProxyTLS`, `TLSMinVersion`, `TLSCACert` config directives
            - Log TLS failures with upstream address and reason
            - Graceful fallback if OpenSSL unavailable at startup
            - _Requirements: 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 11.3, 14.3_

        - [~] 3.3.3 Write unit tests for TLS integration
            - Test handshake success with self-signed cert, cert validation failure, min version enforcement
            - Create `tests/test_tls.c`
            - _Requirements: 3.2, 3.4, 3.6_

        - [~] 3.3.4 Update Makefile for OpenSSL linkage
            - Add `-lssl -lcrypto` to LDFLAGS when TLS enabled
            - Add configure check for OpenSSL availability
            - _Requirements: 3.1_

    - [ ] 3.4 Checkpoint
        - Ensure all tests pass, ask the user if questions arise.

- [ ] 4. Privilege Management, Logging, and Thread Safety

    - [ ] 4.1 Privilege Management
        - [~] 4.1.1 Implement privilege drop in main.c
            - After binding sockets: `chroot()` if `ChrootDir` set, then `setgid()`/`setuid()` for `RunAs` user
            - Call `prctl(PR_SET_NO_NEW_PRIVS, 1)` on Linux after drop
            - Exit with `LOG_ERR` if any step fails
            - _Requirements: 10.1, 10.2, 10.3, 10.4_

        - [~] 4.1.2 Add RunAs and ChrootDir config directives
            - Parse `RunAs <user>` and `ChrootDir <path>` in config.c
            - _Requirements: 10.5_

        - [~] 4.1.3 Write unit tests for privilege management
            - Test drop with invalid user, chroot with invalid path, failure-to-drop exits
            - Create `tests/test_privilege.c`
            - _Requirements: 10.1, 10.2, 10.3_

    - [ ] 4.2 Logging Improvements
        - [~] 4.2.1 Write property test for log sanitization (Property 15)
            - **Property 15: Log output sanitization**
            - Output must not contain raw control chars `0x00-0x1F`/`0x7F` (except space)
            - Create `tests/test_log.c`
            - **Validates: Requirement 11.5**

        - [~] 4.2.2 Implement `log_sanitize()` in utils.c
            - Escape/strip control characters and newlines from log output
            - Apply to all `syslog()` calls that include external input
            - _Requirements: 11.5_

        - [~] 4.2.3 Add log level support and credential suppression
            - Add `LogLevel` config directive (`error`, `warning`, `info`, `debug`)
            - Gate `dump_auth()` and hash-printing behind `debug` flag
            - _Requirements: 11.6, 11.7_

        - [~] 4.2.4 Add structured security event logging
            - Log auth failures with source IP, URL, timestamp
            - Log ACL denials with source IP and matched rule
            - Log TLS failures with upstream address and reason
            - Log config errors with file path and line number
            - _Requirements: 11.1, 11.2, 11.3, 11.4_

    - [ ] 4.3 Thread Safety
        - [~] 4.3.1 Add credential mutex for g_creds
            - Add `pthread_rwlock_t g_creds_lock` in globals.h
            - Wrap all `g_creds` reads/writes with lock/unlock in auth.c, proxy.c, main.c
            - _Requirements: 12.1_

        - [~] 4.3.2 Add PAC mutex and audit existing locks
            - Add `pthread_mutex_t pac_mtx` around all `pac_ctx` operations in pac.c
            - Audit `threads_mtx`, `connection_mtx` usage; ensure all shared list access is guarded
            - Log and abort operation on lock acquisition failure
            - _Requirements: 12.2, 12.3, 12.4_

    - [ ] 4.4 Checkpoint
        - Ensure all tests pass, ask the user if questions arise.

- [ ] 5. Configuration Security, Secure Defaults, and Final Integration

    - [ ] 5.1 Configuration Security
        - [~] 5.1.1 Write property test for config file permission validation (Property 16)
            - **Property 16: Config file permission validation**
            - Warn iff `mode & 077 != 0`; `0600` passes, `0644`/`0666`/`0755` warn
            - Add to `tests/test_config.c`
            - **Validates: Requirement 13.1**

        - [~] 5.1.2 Write property test for password redaction (Property 17)
            - **Property 17: Password redaction in diagnostic output**
            - Keys matching `Password*`/`Pass*` must show `***` not raw value
            - Add to `tests/test_config.c`
            - **Validates: Requirement 13.4**

        - [~] 5.1.3 Implement config file permission and ownership checks
            - `stat()` config file; warn if `st_mode & 077 != 0`
            - When root, reject if `st_uid != geteuid()`
            - _Requirements: 13.1, 13.2_

        - [~] 5.1.4 Implement env var password reading and password redaction
            - Add `PasswordEnv <VARNAME>` directive; read from `getenv()`
            - Support reading password from stdin
            - Mask `Password*`/`Pass*` values in debug/diagnostic output with `***`
            - Warn on unrecognized config directives with name and line number
            - _Requirements: 13.3, 13.4, 13.5_

    - [ ] 5.2 Dependency Audit
        - [~] 5.2.1 Audit and update Duktape
            - Check Duktape 2.7.0 against CVE database; apply patches or update to latest stable
            - Document version, upstream source, and audit results
            - _Requirements: 8.1, 8.2, 8.3_

    - [ ] 5.3 Secure Defaults
        - [~] 5.3.1 Write unit tests for secure defaults
            - Verify defaults: loopback bind, NTLMv2, TLS required, 64 KiB headers, 512 connections, 300s timeout
            - Create `tests/test_defaults.c`
            - _Requirements: 14.1, 14.2, 14.3, 14.4, 14.5, 14.6_

        - [~] 5.3.2 Wire secure defaults into initialization
            - Set loopback bind (`127.0.0.1`/`::1`), NTLMv2, ProxyTLS=yes, MaxHeaderSize=65536, MaxConnections=512, IdleTimeout=300
            - Ensure defaults apply when directives are absent from config
            - _Requirements: 14.1, 14.2, 14.3, 14.4, 14.5, 14.6_

    - [ ] 5.4 Cryptographic Algorithm Documentation
        - [~] 5.4.1 Document weak algorithm usage and risk classification
            - Catalogue DES, MD4, MD5/HMAC-MD5 usage with NTLM version context
            - Classify each as critical/high/medium/low risk
            - Document which NTLM versions (LM, NTLMv1, NTLMv2) require which algorithms
            - Add as comments in xcrypt.c/h and ntlm.c/h
            - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5_

    - [ ] 5.5 Final Integration and Verification
        - [~] 5.5.1 Wire all new config directives into config.c
            - Ensure `Auth`, `ProxyTLS`, `TLSMinVersion`, `TLSCACert`, `MaxHeaderSize`, `MaxConnections`, `IdleTimeout`, `RunAs`, `ChrootDir`, `PasswordEnv`, `LogLevel`, `PACMaxHeap`, `PACMaxExecTime`, `PACMaxFileSize` are all parsed and applied
            - _Requirements: All config-related requirements_

        - [~] 5.5.2 Run full test suite and verify ≥95% coverage
            - Execute `make test-all` with `COVERAGE=1`
            - Verify gcov reports ≥95% statement/branch coverage on modified code
            - Fix any gaps
            - _Requirements: Design Testing Strategy_

    - [ ] 5.6 Final Checkpoint
        - Ensure all tests pass, ask the user if questions arise.

## Notes

- Tasks marked with `*` are optional and can be skipped for faster MVP
- Each task references specific requirements for traceability
- Property tests use theft; unit tests use greatest or plain assert harnesses
- Checkpoints ensure incremental validation between phases
- Prefer refactoring existing code over writing new modules where possible
- All 17 correctness properties from the design are covered as property-based test tasks
