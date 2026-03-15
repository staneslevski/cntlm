# Requirements Document

## Introduction

Cntlm (version 0.94beta1) is an NTLM-authenticating HTTP proxy written in C. The codebase has not been actively maintained for several years and contains multiple categories of security vulnerabilities and outdated practices. This document specifies requirements for a comprehensive security audit and modernization effort covering: cryptographic practices, memory safety, input validation, network security, dependency management, build hardening, privilege management, and code quality.

## Glossary

- **Cntlm**: The NTLM-authenticating HTTP proxy application under audit
- **NTLM_Module**: The NTLM authentication protocol implementation (ntlm.c, ntlm.h)
- **Crypto_Module**: The cryptographic primitives library (xcrypt.c, xcrypt.h) providing DES, MD4, MD5, and HMAC-MD5
- **HTTP_Parser**: The HTTP request/response header and body parsing subsystem (http.c, http.h)
- **Config_Parser**: The configuration file parser (config.c, config.h)
- **ACL_Module**: The access control list subsystem for IP-based allow/deny rules (acl.c, acl.h)
- **Socket_Module**: The network socket handling subsystem (socket.c, socket.h)
- **PAC_Engine**: The Proxy Auto-Config evaluation engine using embedded Duktape JavaScript runtime (pac.c, pac.h)
- **Duktape_Engine**: The embedded Duktape 2.7.0 JavaScript interpreter (duktape/)
- **Forward_Module**: The proxy request forwarding subsystem (forward.c, forward.h)
- **Scanner_Module**: The ISA AV scanner integration plugin (scanner.c, scanner.h)
- **Proxy_Module**: The main proxy connection handling subsystem (proxy.c, proxy.h)
- **Build_System**: The Makefile and configure script used to compile Cntlm
- **Credential_Store**: The in-memory storage of NTLM credentials (auth.c, auth.h, globals.h)

## Requirements

### Requirement 1: Cryptographic Algorithm Audit

**User Story:** As a security analyst, I want to identify and catalogue all uses of weak or obsolete cryptographic algorithms, so that they can be replaced with modern alternatives.

#### Acceptance Criteria

1. THE Crypto_Module SHALL document all instances where DES encryption is used and the NTLM protocol version requiring each instance
2. THE Crypto_Module SHALL document all instances where MD4 hashing is used and the NTLM protocol version requiring each instance
3. THE Crypto_Module SHALL document all instances where MD5 and HMAC-MD5 are used and the NTLM protocol version requiring each instance
4. WHEN a cryptographic algorithm is identified as weak, THE Crypto_Module SHALL classify the algorithm risk as "critical", "high", "medium", or "low" based on known attack feasibility
5. THE NTLM_Module SHALL document which NTLM authentication versions (LM, NTLMv1, NTLMv2) are supported and which weak algorithms each version requires

### Requirement 2: Cryptographic Modernization

**User Story:** As a security analyst, I want to replace or mitigate weak cryptographic primitives, so that authentication is resistant to known attacks.

#### Acceptance Criteria

1. THE NTLM_Module SHALL disable LM authentication by default, as LM uses DES with known weaknesses
2. THE NTLM_Module SHALL disable NTLMv1 authentication by default, as NTLMv1 uses DES and MD4 with known weaknesses
3. THE NTLM_Module SHALL default to NTLMv2 authentication, which provides stronger challenge-response security
4. WHERE a configuration option enables legacy NTLM versions, THE Config_Parser SHALL log a warning indicating the security risk
5. THE Crypto_Module SHALL use constant-time comparison functions for all hash and credential comparisons to prevent timing side-channel attacks
6. THE Credential_Store SHALL use `compat_memset_s` or equivalent to zero sensitive data (passwords, hashes) before freeing memory

### Requirement 3: TLS/SSL Support for Upstream Proxy Connections

**User Story:** As a security analyst, I want Cntlm to support TLS-encrypted connections to upstream proxy servers, so that NTLM credentials are not transmitted in plaintext over the network.

#### Acceptance Criteria

1. THE Forward_Module SHALL support TLS-encrypted connections to upstream HTTPS proxy servers
2. THE Forward_Module SHALL validate upstream proxy server TLS certificates against system-trusted certificate authorities by default
3. WHERE a configuration option specifies a custom CA certificate path, THE Forward_Module SHALL use the specified CA certificate for validation
4. IF a TLS certificate validation failure occurs, THEN THE Forward_Module SHALL refuse the connection and log the failure reason
5. THE Config_Parser SHALL support a configuration directive to specify the minimum acceptable TLS version (TLS 1.2 or higher)
6. THE Forward_Module SHALL reject TLS connections using protocol versions below the configured minimum

### Requirement 4: Memory Safety Audit and Remediation

**User Story:** As a security analyst, I want to identify and fix all memory safety vulnerabilities, so that the proxy is resistant to buffer overflow and memory corruption attacks.

#### Acceptance Criteria

1. THE HTTP_Parser SHALL validate all Content-Length header values as non-negative integers within the range of the `length_t` type before use
2. THE HTTP_Parser SHALL enforce a configurable maximum header size limit and reject requests exceeding the limit
3. THE Socket_Module SHALL enforce an upper bound on buffer reallocation in `so_recvln` to prevent unbounded memory growth
4. THE Config_Parser SHALL validate all string inputs against destination buffer sizes before copying
5. WHEN `malloc`, `realloc`, or `calloc` returns NULL, THE Cntlm SHALL log the allocation failure and terminate the affected operation gracefully without crashing
6. THE Cntlm SHALL replace all uses of `sprintf` with `snprintf` using explicit buffer size limits
7. THE Cntlm SHALL replace all uses of `strcpy` and `strcat` with `strlcpy` and `strlcat` respectively
8. THE Credential_Store SHALL zero all password and hash buffers using `compat_memset_s` before deallocation

### Requirement 5: Input Validation and Sanitization

**User Story:** As a security analyst, I want all external inputs to be validated and sanitized, so that the proxy is resistant to injection and parsing attacks.

#### Acceptance Criteria

1. THE HTTP_Parser SHALL validate HTTP method strings against a whitelist of permitted methods (GET, POST, PUT, DELETE, HEAD, OPTIONS, CONNECT, PATCH, TRACE)
2. THE HTTP_Parser SHALL validate HTTP version strings to match the pattern "HTTP/1.0" or "HTTP/1.1"
3. THE HTTP_Parser SHALL reject HTTP headers containing null bytes or control characters (except CRLF line terminators)
4. THE Config_Parser SHALL reject configuration values containing null bytes
5. THE ACL_Module SHALL validate CIDR mask values to be within the range 0-32 for IPv4 and 0-128 for IPv6
6. WHEN the HTTP_Parser receives a malformed request, THE HTTP_Parser SHALL return an appropriate HTTP error response (400 Bad Request) and log the rejection reason
7. THE PAC_Engine SHALL sanitize URL and hostname inputs before passing them to JavaScript evaluation to prevent script injection

### Requirement 6: PAC Engine Security Hardening

**User Story:** As a security analyst, I want the PAC JavaScript evaluation engine to be sandboxed and hardened, so that malicious PAC files cannot compromise the proxy.

#### Acceptance Criteria

1. THE PAC_Engine SHALL execute PAC scripts within a restricted Duktape sandbox with no filesystem or network access beyond DNS resolution
2. THE PAC_Engine SHALL enforce a maximum execution time limit for PAC script evaluation to prevent denial-of-service via infinite loops
3. THE PAC_Engine SHALL enforce a maximum memory allocation limit for the Duktape heap to prevent memory exhaustion
4. THE PAC_Engine SHALL validate that PAC file content does not exceed a configurable maximum size before evaluation
5. IF a PAC script execution exceeds the time or memory limit, THEN THE PAC_Engine SHALL terminate the evaluation and log the violation
6. THE PAC_Engine SHALL use parameterized function calls instead of string concatenation with `duk_eval_string` to invoke `FindProxyForURL`, preventing JavaScript injection

### Requirement 7: Network Security Hardening

**User Story:** As a security analyst, I want network-level security controls to be modernized, so that the proxy is resistant to network-based attacks.

#### Acceptance Criteria

1. THE ACL_Module SHALL support IPv6 addresses in ACL rules in addition to IPv4
2. THE Socket_Module SHALL set `TCP_NODELAY` on proxy connections to prevent data leakage through timing analysis of Nagle buffering
3. THE Socket_Module SHALL set `SO_KEEPALIVE` on long-lived connections to detect and clean up dead connections
4. THE Cntlm SHALL bind to the loopback interface (127.0.0.1/::1) by default, requiring explicit configuration to listen on external interfaces
5. THE Proxy_Module SHALL enforce a configurable maximum number of concurrent connections to prevent resource exhaustion
6. THE Proxy_Module SHALL enforce a configurable idle connection timeout to reclaim resources from stale connections

### Requirement 8: Dependency Security

**User Story:** As a security analyst, I want all third-party dependencies to be audited and updated, so that known vulnerabilities in dependencies do not affect the proxy.

#### Acceptance Criteria

1. THE Duktape_Engine SHALL be updated from version 2.7.0 to the latest stable release, or the current version SHALL be audited against the Duktape CVE database with all applicable patches applied
2. THE Build_System SHALL document all third-party code embedded in the repository with version numbers and upstream sources
3. THE Build_System SHALL include a process for checking embedded dependencies against known vulnerability databases

### Requirement 9: Build System Hardening

**User Story:** As a security analyst, I want the build system to enable all available compiler security features, so that compiled binaries are hardened against exploitation.

#### Acceptance Criteria

1. THE Build_System SHALL enable stack protector flags (`-fstack-protector-strong`) by default in release builds
2. THE Build_System SHALL enable position-independent executable flags (`-fPIE` and `-pie`) by default
3. THE Build_System SHALL enable full RELRO (`-Wl,-z,relro,-z,now`) by default
4. THE Build_System SHALL enable `_FORTIFY_SOURCE=2` instead of the current `_FORTIFY_SOURCE=1`
5. THE Build_System SHALL enable `-fno-strict-overflow` and `-fwrapv` to prevent undefined behavior from signed integer overflow
6. THE Build_System SHALL integrate a static analysis target (e.g., `make analyze`) using `clang --analyze` or `cppcheck`
7. THE Build_System SHALL enable AddressSanitizer and UndefinedBehaviorSanitizer in a dedicated debug/test build configuration
8. THE Build_System SHALL treat all compiler warnings as errors (`-Werror`) in CI builds

### Requirement 10: Privilege Management

**User Story:** As a security analyst, I want the proxy to operate with minimal privileges, so that a compromise of the proxy limits the attacker's access.

#### Acceptance Criteria

1. THE Cntlm SHALL drop root privileges to a configurable unprivileged user/group after binding to privileged ports
2. THE Cntlm SHALL call `chroot` to a configurable restricted directory after initialization when running as root
3. IF privilege dropping fails, THEN THE Cntlm SHALL refuse to continue execution and log the failure
4. THE Cntlm SHALL set the `no_new_privs` flag (via `prctl(PR_SET_NO_NEW_PRIVS)`) on Linux after initialization to prevent privilege escalation
5. THE Config_Parser SHALL support `RunAs` and `ChrootDir` configuration directives for specifying the unprivileged user and chroot path

### Requirement 11: Logging and Error Handling

**User Story:** As a security analyst, I want comprehensive and secure logging, so that security events are recorded for audit and incident response.

#### Acceptance Criteria

1. THE Cntlm SHALL log all authentication failures with the source IP address, requested URL, and timestamp
2. THE Cntlm SHALL log all ACL denials with the source IP address and the matched rule
3. THE Cntlm SHALL log all TLS connection failures with the upstream server address and failure reason
4. THE Cntlm SHALL log all configuration parsing errors with the file path and line number
5. THE Cntlm SHALL sanitize all log output to prevent log injection attacks (strip or escape control characters, newlines)
6. THE Cntlm SHALL provide configurable log verbosity levels (error, warning, info, debug)
7. IF the `debug` global flag is disabled, THEN THE Cntlm SHALL suppress credential and hash values from log output

### Requirement 12: Thread Safety and Concurrency

**User Story:** As a security analyst, I want all shared state to be properly synchronized, so that race conditions cannot lead to security vulnerabilities.

#### Acceptance Criteria

1. THE Cntlm SHALL protect all accesses to `g_creds` (global credentials) with a mutex or read-write lock
2. THE Cntlm SHALL protect all accesses to shared lists (`threads_list`, `connection_list`, `header_list`, `noproxy_list`) with their respective mutexes
3. THE PAC_Engine SHALL serialize access to the global `pac_ctx` Duktape context, as Duktape is not thread-safe
4. IF a thread encounters a lock acquisition failure, THEN THE Cntlm SHALL log the failure and terminate the affected operation without corrupting shared state

### Requirement 13: Configuration Security

**User Story:** As a security analyst, I want the configuration system to be secure by default, so that misconfiguration does not expose the proxy to attack.

#### Acceptance Criteria

1. THE Config_Parser SHALL verify that the configuration file has restrictive permissions (readable only by owner, mode 0600) and log a warning if permissions are too open
2. THE Config_Parser SHALL reject configuration files owned by a different user than the process effective user when running as root
3. THE Cntlm SHALL support reading passwords from environment variables or stdin as alternatives to storing them in the configuration file
4. THE Config_Parser SHALL mask or redact password values in all diagnostic output and debug logging
5. WHEN a configuration directive is unrecognized, THE Config_Parser SHALL log a warning with the directive name and line number

### Requirement 14: Secure Defaults

**User Story:** As a security analyst, I want the proxy to ship with secure default settings, so that a minimal configuration is safe to deploy.

#### Acceptance Criteria

1. THE Cntlm SHALL default to listening only on the loopback interface (127.0.0.1 and ::1)
2. THE Cntlm SHALL default to NTLMv2 authentication with NTLMv1 and LM disabled
3. THE Cntlm SHALL default to requiring TLS for upstream proxy connections when TLS support is available
4. THE Cntlm SHALL default to a maximum header size of 64 KiB
5. THE Cntlm SHALL default to a maximum of 512 concurrent connections
6. THE Cntlm SHALL default to an idle connection timeout of 300 seconds
