#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <Windows.h>
#include <iostream>
#include <string>
#include <vector>
#include <atomic>
#include <thread>
#include <cstdarg>  // for va_list, va_start, va_end
#include <cstdlib>  // for getenv, strtoll
#include <cerrno>   // for errno / ERANGE (F-19 Content-Length bounds check)
#include <cstring>  // for strrchr
#include "../pipe_protocol.h"
#include "activity_log.h"
#include "listener_policy.h"
#include "schannel_tls.h"

// Reported in the activity log's server.start event so a log can be tied to
// the build that produced it.
#define OBSIDIAN_SERVER_VERSION "1.3.0"

// Global authentication token
static std::string g_authToken;

// Id of the request currently being served, so the pipe layer can tag its
// events with it. Safe as a plain global: the server handles one connection at
// a time in its accept loop. Zero means "no request in flight".
static unsigned long long g_currentRequestId = 0;

// The validated listener configuration, resolved once in main() before
// anything binds. A plain global for the same reason g_currentRequestId is one:
// the server handles a single connection at a time in its accept loop, so there
// is no concurrent reader to synchronise with. Read-only after start-up.
static Listener::Options g_listener;

// Log file handle for diagnostics (server runs without console window)
static FILE* g_logFile = nullptr;

// Directory the executable lives in, with a trailing slash. Captured during
// InitLogging so the JSONL activity log can be opened alongside the text one.
static std::string g_exeDir;

// Initialize file-based logging next to the executable
static void InitLogging() {
    // Get executable directory
    char exePath[MAX_PATH];
    if (GetModuleFileNameA(nullptr, exePath, MAX_PATH)) {
        char* lastSlash = strrchr(exePath, '\\');
        if (lastSlash) {
            *(lastSlash + 1) = '\0';
        }
        g_exeDir = std::string(exePath);
        std::string logPath = g_exeDir + "obsidian_server.log";
        g_logFile = fopen(logPath.c_str(), "w");
    }
    // If log file can't be opened, logging still works via stdout (if console exists)
}

// The text log had no ceiling, and unauthenticated requests write to it (the
// request line, a rejected Host), so a peer could grow it until the disk was
// full. Past this size it stops, saying so once.
static const long long MAX_TEXT_LOG_BYTES = 32LL * 1024 * 1024;
static long long g_textLogBytes = 0;
static bool g_textLogCapped = false;

// Simple logging -- writes to log file and stdout
void Log(const char* format, ...) {
    char buffer[1024];
    va_list args;
    va_start(args, format);
    vsnprintf(buffer, sizeof(buffer), format, args);
    va_end(args);

    // Several callers format text that arrived before authentication (method,
    // path, Host, Origin). A CR or LF in it would let a peer forge whole lines
    // in obsidian_server.log, so control characters are neutralised here, at
    // the single sink, rather than at each call site.
    for (char* p = buffer; *p != '\0'; p++) {
        const unsigned char c = static_cast<unsigned char>(*p);
        if (c < 0x20 || c == 0x7F) {
            *p = '?';
        }
    }

    // Always try stdout (works when console is attached)
    std::cout << "[Obsidian] " << buffer << std::endl;

    // Also write to log file (works when running headless via CREATE_NO_WINDOW)
    if (g_logFile && !g_textLogCapped) {
        if (g_textLogBytes >= MAX_TEXT_LOG_BYTES) {
            fprintf(g_logFile, "[Obsidian] log size cap reached; further lines dropped\n");
            g_textLogCapped = true;
        } else {
            const int written = fprintf(g_logFile, "[Obsidian] %s\n", buffer);
            if (written > 0) g_textLogBytes += written;
        }
        fflush(g_logFile);  // Flush immediately so logs survive crashes
    }

    // Mirror into the JSONL so it is a complete record. This text already goes
    // to obsidian_server.log, so nothing new reaches disk here. Low priority:
    // free text is the first thing dropped when the activity log nears its cap.
    if (ActivityLog::Active()) {
        ActivityLog::Event("log", ActivityLog::LOW_PRIORITY).Str("msg", buffer);
    }
}

// Constant-time string comparison to prevent timing attacks
bool SecureCompare(const char* a, const char* b, size_t len) {
    volatile unsigned char result = 0;
    for (size_t i = 0; i < len; i++) {
        result |= a[i] ^ b[i];
    }
    return result == 0;
}

// The same rule the plugin applies to a pinned token (length 32-256, RFC 6750
// token68 characters). It used to be applied only to pinned tokens: a manual
// launch with OBSIDIAN_AUTH_TOKEN=x served a one-character bearer token.
static bool AcceptToken(const std::string& candidate, const char* source) {
    std::string error;
    if (!Listener::IsPinnedToken(candidate, error)) {
        Log("Refusing the auth token from %s: %s", source, error.c_str());
        return false;
    }
    g_authToken = candidate;
    Log("Auth token loaded from %s (%zu bytes)", source, g_authToken.size());
    return true;
}

// Load authentication token (env var first, file fallback)
bool LoadAuthToken() {
    // Try environment variable first. The plugin hands it over in this
    // process's private environment block (never its own environment).
    const char* envToken = getenv("OBSIDIAN_AUTH_TOKEN");
    if (envToken && envToken[0] != '\0') {
        const std::string candidate = envToken;
        // Nothing this process starts needs the token; don't leave it lying in
        // the environment for one to inherit.
        SetEnvironmentVariableA("OBSIDIAN_AUTH_TOKEN", nullptr);
        _putenv_s("OBSIDIAN_AUTH_TOKEN", "");
        return AcceptToken(candidate, "the environment");
    }

    Log("No OBSIDIAN_AUTH_TOKEN env var, trying token file...");

    // Fall back to token file (for Python bridge or manual server launch)
    char tempPath[MAX_PATH];
    if (!GetTempPathA(MAX_PATH, tempPath)) {
        Log("Failed to get temp path: %d", GetLastError());
        return false;
    }

    std::string tokenPath = std::string(tempPath) + "x64dbg_mcp_token.txt";
    Log("Loading auth token from: %s", tokenPath.c_str());

    // Use Win32 API instead of std::ifstream for better compatibility
    HANDLE hFile = CreateFileA(
        tokenPath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr
    );

    if (hFile == INVALID_HANDLE_VALUE) {
        Log("Failed to open token file (error %d) - plugin may not be loaded", GetLastError());
        return false;
    }

    char tokenBuf[256] = {};
    DWORD bytesRead = 0;
    if (!ReadFile(hFile, tokenBuf, sizeof(tokenBuf) - 1, &bytesRead, nullptr) || bytesRead == 0) {
        Log("Failed to read token file (error %d)", GetLastError());
        CloseHandle(hFile);
        return false;
    }
    CloseHandle(hFile);

    // Trim trailing whitespace/newlines
    while (bytesRead > 0 && (tokenBuf[bytesRead - 1] == '\r' || tokenBuf[bytesRead - 1] == '\n' || tokenBuf[bytesRead - 1] == ' ')) {
        bytesRead--;
    }
    tokenBuf[bytesRead] = '\0';

    if (bytesRead == 0) {
        Log("Token file is empty");
        return false;
    }

    const std::string candidate(tokenBuf, bytesRead);
    SecureZeroMemory(tokenBuf, sizeof(tokenBuf));
    return AcceptToken(candidate, "the token file");
}

// HTTP header lookup (CWE-20)
//
// Both header consumers here used to do a bare request.find("Content-Length:")
// / find("Authorization:") with a single lowercase fallback. That is wrong in
// two independent ways:
//
//   * UNANCHORED. "Content-Length:" is a SUBSTRING of "X-My-Content-Length:",
//     and std::string::find returns the EARLIEST match, so a header the client
//     invented could beat the real one. Reached before authentication, so an
//     unauthenticated peer could steer the body length the server waits for.
//   * CASE-BRITTLE. RFC 9110 header names are case-insensitive, but only the
//     two hard-coded spellings matched: "Content-length:" (lowercase L) hit
//     neither branch, so the body was silently never read and the handler saw
//     a bodyless request. Latent only because the shipped client is Python
//     requests, which happens to send the exact casing this matched.
//
// This helper fixes both: it walks the header SECTION line by line, anchors the
// name at the start of a line, and compares it case-insensitively up to the
// colon. Header values may not span lines here (obs-fold is deprecated by
// RFC 9110 and this API never emits it), so a per-line scan is complete.

// ASCII-only case-insensitive compare. Deliberately not tolower()/_stricmp:
// those honour the C locale, and in a Turkish locale 'I' does not fold to 'i'
// -- a locale-dependent header parser is a bug waiting for a non-English host.
// HTTP field names are ASCII, so folding only A-Z is both correct and total.
static bool AsciiEqualsIgnoreCase(const char* a, const char* b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb - 'A' + 'a');
        if (ca != cb) return false;
    }
    return true;
}

static bool FindHeaderValue(const std::string& request, const char* name,
                            std::string& outValue) {
    outValue.clear();

    const size_t nameLen = strlen(name);

    // Bound the scan to the header section. Without this a body that happens to
    // contain "Content-Length: 5" would be parsed as a header.
    size_t limit = request.find("\r\n\r\n");
    if (limit == std::string::npos) {
        limit = request.size();
    }

    // Skip the request line; headers begin after the first CRLF.
    size_t lineStart = request.find("\r\n");
    if (lineStart == std::string::npos || lineStart >= limit) {
        return false;
    }
    lineStart += 2;

    while (lineStart < limit) {
        size_t lineEnd = request.find("\r\n", lineStart);
        if (lineEnd == std::string::npos || lineEnd > limit) {
            lineEnd = limit;
        }
        if (lineEnd == lineStart) {
            break;  // blank line: end of the header section
        }

        size_t colon = request.find(':', lineStart);
        if (colon != std::string::npos && colon < lineEnd) {
            size_t thisNameLen = colon - lineStart;
            if (thisNameLen == nameLen &&
                AsciiEqualsIgnoreCase(request.c_str() + lineStart, name, nameLen)) {
                size_t valStart = colon + 1;
                while (valStart < lineEnd &&
                       (request[valStart] == ' ' || request[valStart] == '\t')) {
                    valStart++;
                }
                size_t valEnd = lineEnd;
                while (valEnd > valStart &&
                       (request[valEnd - 1] == ' ' || request[valEnd - 1] == '\t')) {
                    valEnd--;
                }
                outValue = request.substr(valStart, valEnd - valStart);
                return true;
            }
        }

        if (lineEnd == limit) {
            break;
        }
        lineStart = lineEnd + 2;
    }

    return false;
}

// Validate Authorization header
bool ValidateAuthHeader(const std::string& request) {
    // SECURITY: Require authentication - fail closed if no token configured
    if (g_authToken.empty()) {
        Log("Authentication required but no token configured - rejecting request");
        return false;
    }

    // Find the Authorization header by name, anchored and case-insensitively.
    // The old substring search would also have matched a header the client
    // invented ("X-Not-Authorization:") and, being earliest-match, could pick
    // that one over the genuine header.
    std::string authValue;
    if (!FindHeaderValue(request, "Authorization", authValue)) {
        Log("Missing Authorization header");
        return false;
    }

    // Expect "Bearer <token>". The scheme name is case-insensitive per RFC 9110
    // and must be at the START of the value -- searching for "Bearer " anywhere
    // would accept it appearing inside the token itself.
    const char* kBearer = "Bearer ";
    const size_t kBearerLen = 7;
    if (authValue.size() <= kBearerLen ||
        !AsciiEqualsIgnoreCase(authValue.c_str(), kBearer, kBearerLen)) {
        Log("Invalid Authorization format (expected 'Bearer <token>')");
        return false;
    }

    std::string providedToken = authValue.substr(kBearerLen);

    // Constant-time comparison to prevent timing attacks
    if (providedToken.length() != g_authToken.length()) {
        Log("Invalid token (wrong length)");
        return false;
    }

    if (!SecureCompare(providedToken.c_str(), g_authToken.c_str(), g_authToken.length())) {
        Log("Invalid token (mismatch)");
        return false;
    }

    return true;
}

// Named Pipe client to communicate with plugin
//
// Hardening (review findings M2, M6, L1, L7):
//
//   * The pipe SERVER is authenticated, not just the client. The plugin checks
//     that the process dialling it is the obsidian_server it spawned; this
//     side now checks, via GetNamedPipeServerProcessId, that the process
//     serving the pipe is the x64dbg that spawned it (--plugin-pid). A process
//     that squatted the pipe name would otherwise receive every authenticated
//     request and could answer with fabricated debugger state.
//   * SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION: whoever serves the pipe
//     may learn who we are, never act as us.
//   * Every read is exact-length and every I/O has a timeout. A short read used
//     to splice a zero-filled tail onto the response; a hung plugin used to
//     hang this single-threaded server forever.
//   * Any framing failure (oversized or short frame, timeout) RESETS the
//     connection instead of leaving unread bytes in the pipe. Leaving them was
//     fatal: the next read took four bytes of stale JSON as a length, every
//     later request failed, and the idle ping made the server exit for the
//     rest of the session.
class PipeClient {
private:
    HANDLE m_pipe = INVALID_HANDLE_VALUE;
    std::atomic<bool> m_connected{false};
    std::string m_name = Protocol::PIPE_NAME;
    unsigned long m_expectedServerPid = 0;

    // Writing the request and reading a frame body are quick; waiting for the
    // response LENGTH is where the plugin does its work, and its wait handlers
    // legitimately take up to five minutes. Bounded, but above that.
    static const DWORD WRITE_TIMEOUT_MS = 10000;
    static const DWORD RESPONSE_WAIT_TIMEOUT_MS = 330000;
    static const DWORD BODY_TIMEOUT_MS = 30000;

    // One overlapped ReadFile/WriteFile bounded by timeoutMs. On timeout the
    // I/O is cancelled and fully completed before returning, so the buffer is
    // never written after this function has handed it back.
    bool OverlappedIo(bool write, void* buffer, DWORD length, DWORD timeoutMs,
                      DWORD& transferred) {
        transferred = 0;
        OVERLAPPED overlapped = {};
        overlapped.hEvent = CreateEventA(nullptr, TRUE, FALSE, nullptr);
        if (overlapped.hEvent == nullptr) {
            return false;
        }
        BOOL ok = write ? WriteFile(m_pipe, buffer, length, nullptr, &overlapped)
                        : ReadFile(m_pipe, buffer, length, nullptr, &overlapped);
        DWORD error = ok ? ERROR_SUCCESS : GetLastError();
        if (!ok && error != ERROR_IO_PENDING) {
            CloseHandle(overlapped.hEvent);
            SetLastError(error);
            return false;
        }
        if (WaitForSingleObject(overlapped.hEvent, timeoutMs) != WAIT_OBJECT_0) {
            CancelIoEx(m_pipe, &overlapped);
            GetOverlappedResult(m_pipe, &overlapped, &transferred, TRUE);
            CloseHandle(overlapped.hEvent);
            transferred = 0;
            SetLastError(WAIT_TIMEOUT);
            return false;
        }
        ok = GetOverlappedResult(m_pipe, &overlapped, &transferred, FALSE);
        error = ok ? ERROR_SUCCESS : GetLastError();
        CloseHandle(overlapped.hEvent);
        SetLastError(error);
        return ok != FALSE;
    }

    bool WriteExact(const void* data, DWORD length, DWORD timeoutMs) {
        const char* cursor = static_cast<const char*>(data);
        while (length > 0) {
            DWORD written = 0;
            if (!OverlappedIo(true, const_cast<char*>(cursor), length, timeoutMs, written) ||
                written == 0) {
                return false;
            }
            cursor += written;
            length -= written;
        }
        return true;
    }

    // The client end of a pipe reads in byte mode, so a frame can arrive in
    // pieces. Loop until all of it is here or the pipe fails.
    bool ReadExact(void* data, DWORD length, DWORD timeoutMs) {
        char* cursor = static_cast<char*>(data);
        while (length > 0) {
            DWORD got = 0;
            if (!OverlappedIo(false, cursor, length, timeoutMs, got) || got == 0) {
                return false;
            }
            cursor += got;
            length -= got;
        }
        return true;
    }

public:
    void Configure(const std::string& name, unsigned long expectedServerPid) {
        if (!name.empty()) {
            m_name = name;
        }
        m_expectedServerPid = expectedServerPid;
    }

    bool Connect() {
        Log("Connecting to plugin pipe: %s", m_name.c_str());

        // Try to connect to the named pipe (plugin is the server)
        for (int attempts = 0; attempts < 10; attempts++) {
            m_pipe = CreateFileA(
                m_name.c_str(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                nullptr,
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                nullptr
            );

            if (m_pipe != INVALID_HANDLE_VALUE) {
                break;
            }

            if (GetLastError() != ERROR_PIPE_BUSY) {
                Log("Failed to connect to pipe: %d", GetLastError());
                return false;
            }

            Log("Pipe busy, retrying... (attempt %d/10)", attempts + 1);
            Sleep(500);  // Wait before retry
        }

        if (m_pipe == INVALID_HANDLE_VALUE) {
            Log("Failed to connect: pipe busy");
            return false;
        }

        if (m_expectedServerPid != 0) {
            ULONG serverPid = 0;
            if (!GetNamedPipeServerProcessId(m_pipe, &serverPid) ||
                serverPid != m_expectedServerPid) {
                Log("Refusing pipe %s: served by PID %lu, expected the x64dbg "
                    "that spawned this server (PID %lu)", m_name.c_str(),
                    static_cast<unsigned long>(serverPid), m_expectedServerPid);
                CloseHandle(m_pipe);
                m_pipe = INVALID_HANDLE_VALUE;
                return false;
            }
        } else {
            Log("WARNING: no --plugin-pid given (manual launch?); the pipe "
                "server's identity is not being verified");
        }

        m_connected = true;
        Log("Connected to plugin pipe");
        return true;
    }

    // Drop the current connection and dial again. Used after a framing failure
    // so the next request starts on a clean frame boundary; the plugin keeps
    // its pipe instance and accepts the reconnect.
    bool Reconnect() {
        Disconnect();
        return Connect();
    }

    // The plugin round-trip is where hangs and stalls actually happen, and it
    // was previously invisible: nothing recorded how long it took or whether
    // it failed. Timed here rather than at each of the five return paths.
    bool SendRequest(const std::string& jsonRequest, std::string& jsonResponse) {
        const unsigned long long startMs = ActivityLog::NowMs();
        bool ok = SendRequestInner(jsonRequest, jsonResponse);

        // Captured before anything else runs. GetLastError() is thread-local
        // and clobbered by the next API call that sets it, so reading it from
        // inside the Event chain -- after the constructor, GetTickCount64 and
        // several snprintf calls -- recorded whatever those left behind
        // rather than the failure being logged.
        const DWORD winErr = ok ? 0 : GetLastError();

        ActivityLog::Event(ok ? "pipe.roundtrip" : "pipe.error")
            .Num("id", static_cast<long long>(g_currentRequestId))
            .Num("req_bytes", static_cast<long long>(jsonRequest.size()))
            .Num("resp_bytes", static_cast<long long>(jsonResponse.size()))
            .Num("ms", static_cast<long long>(ActivityLog::NowMs() - startMs))
            .Num("win_err", static_cast<long long>(winErr))
            .Body("request", jsonRequest)
            .Body("response", jsonResponse);
        return ok;
    }

private:
    bool SendRequestInner(const std::string& jsonRequest, std::string& jsonResponse) {
        if (!m_connected || m_pipe == INVALID_HANDLE_VALUE) {
            return false;
        }

        if (jsonRequest.size() > Protocol::MAX_MESSAGE_SIZE) {
            Log("Request too large for the pipe: %zu bytes", jsonRequest.size());
            return false;  // nothing written, framing intact
        }

        // Send length prefix + JSON
        uint32_t length = static_cast<uint32_t>(jsonRequest.size());

        if (!WriteExact(&length, sizeof(length), WRITE_TIMEOUT_MS) ||
            !WriteExact(jsonRequest.data(), length, WRITE_TIMEOUT_MS)) {
            Log("Failed to write request: %d", GetLastError());
            ResetAfterFramingFailure();
            return false;
        }

        // Read response length
        uint32_t responseLength = 0;
        if (!ReadExact(&responseLength, sizeof(responseLength), RESPONSE_WAIT_TIMEOUT_MS)) {
            Log("Failed to read response length: %d", GetLastError());
            ResetAfterFramingFailure();
            return false;
        }

        if (responseLength > Protocol::MAX_MESSAGE_SIZE) {
            // The plugin caps its own responses, so this means the two ends
            // disagree about framing. The unread body must not stay in the
            // pipe -- reset rather than read it as the next length.
            Log("Response too large: %u bytes; resetting the pipe", responseLength);
            ResetAfterFramingFailure();
            return false;
        }

        // Read response data. std::string, not vector<char>: a zero-length
        // frame then needs no special case.
        std::string buffer(responseLength, '\0');
        if (responseLength > 0 &&
            !ReadExact(&buffer[0], responseLength, BODY_TIMEOUT_MS)) {
            Log("Failed to read response body: %d", GetLastError());
            ResetAfterFramingFailure();
            return false;
        }

        jsonResponse.swap(buffer);
        return true;
    }

    void ResetAfterFramingFailure() {
        const DWORD savedError = GetLastError();
        if (!Reconnect()) {
            Log("Could not re-establish the plugin pipe after a framing failure");
        }
        SetLastError(savedError);
    }

public:

    void Disconnect() {
        if (m_pipe != INVALID_HANDLE_VALUE) {
            CloseHandle(m_pipe);
            m_pipe = INVALID_HANDLE_VALUE;
        }
        m_connected = false;
    }

    ~PipeClient() {
        Disconnect();
    }
};

// Global pipe client
static PipeClient g_pipeClient;

// Finding F-19 -- pre-authentication unbounded request read.
//
// The old read path had three separate problems, all of them reachable BEFORE
// ValidateAuthHeader ever runs, i.e. by an unauthenticated client:
//
//  1. Content-Length was parsed with atoi() and used with no upper bound, so a
//     client could announce any size and the server would keep appending to a
//     std::string until the process ran out of address space.
//  2. The loop guard was `(int)bodyReceived < contentLength` -- a SIGNED
//     comparison against a size_t cast to int. Past 2 GiB that cast goes
//     NEGATIVE, so the guard flips to permanently true and the loop can never
//     terminate on length. It could only ever end on a recv error.
//  3. There is one accept loop and no threads, so a client that connects and
//     then trickles bytes (or simply never finishes its headers) blocks every
//     other client. Classic slowloris; the 5-second SO_RCVTIMEO bounds each
//     individual recv but nothing bounded the request as a whole, so a peer
//     sending one byte every four seconds held the server forever.
//
// The bounds below fix all three: a cap on the header section, a cap on the
// declared and actual body size, size_t comparisons throughout, and a
// wall-clock deadline for the entire request regardless of how it is paced.
// A violation is answered with 413 / 431 / 408 as appropriate and the
// connection is closed WITHOUT the request ever reaching HandleHTTPRequest.

// Largest header section (request line + headers + the blank line) accepted.
// 16 KiB is well above any legitimate request this API receives and is the
// conventional limit for HTTP servers.
static const size_t MAX_HEADER_SIZE = 16 * 1024;

// Largest request body accepted. Matched to the pipe's message ceiling: a body
// larger than that cannot be forwarded to the plugin anyway, so accepting it
// would only mean buffering memory in order to fail later.
static const size_t MAX_CONTENT_LENGTH = Protocol::MAX_MESSAGE_SIZE;

// Wall-clock budget for reading one complete request, independent of the
// per-recv socket timeout. This is the part that actually stops slowloris.
static const unsigned long long REQUEST_DEADLINE_MS = 15000;

// Budget for the header section alone, within REQUEST_DEADLINE_MS. A real
// client sends its headers immediately; only a stalling peer needs longer.
static const unsigned long long HEADER_DEADLINE_MS = 5000;

// How long StartHTTPServer keeps retrying a bind that fails with
// WSAEADDRINUSE before giving up. Covers the TIME_WAIT a previous server
// instance can leave behind (240 s on old Windows defaults, 120 s on current).
static const unsigned long long BIND_RETRY_MS = 130000;

// Parse a Content-Length header value. Returns false if the value is absent-
// but-present-looking, malformed, negative, or above MAX_CONTENT_LENGTH.
// strtoll rather than atoi: atoi has no way to report failure and no way to
// report overflow, and "no way to report failure" is how unbounded reads start.
static bool ParseContentLength(const std::string& request, bool& found, size_t& outLength) {
    found = false;
    outLength = 0;

    // Anchored, case-insensitive lookup -- see FindHeaderValue for why the old
    // substring search was both spoofable and case-brittle.
    std::string value_str;
    if (!FindHeaderValue(request, "Content-Length", value_str)) {
        return true;  // no body declared -- not an error
    }

    found = true;

    if (value_str.empty()) {
        Log("Rejecting request: Content-Length is empty");
        return false;
    }

    const char* begin = value_str.c_str();
    char* end = nullptr;
    errno = 0;
    long long value = strtoll(begin, &end, 10);

    if (end == begin) {
        Log("Rejecting request: Content-Length is not a number");
        return false;
    }
    // Reject trailing garbage ("10abc", "5 7"). strtoll stops at the first
    // non-digit and would otherwise report success on a value the peer and this
    // server disagree about.
    if (*end != '\0') {
        Log("Rejecting request: Content-Length has trailing characters");
        return false;
    }
    if (errno == ERANGE || value < 0) {
        Log("Rejecting request: Content-Length out of range");
        return false;
    }
    if ((unsigned long long)value > (unsigned long long)MAX_CONTENT_LENGTH) {
        Log("Rejecting request: Content-Length %lld exceeds the %zu byte cap",
            value, MAX_CONTENT_LENGTH);
        return false;
    }

    outLength = (size_t)value;
    return true;
}

// send() returns how many bytes it actually queued, which for a large response
// (a READ_MEMORY dump, say) is routinely LESS than asked for. The old code
// ignored the return value entirely, so an oversized response was silently
// truncated on the wire: the client had a Content-Length promising more than it
// would ever receive and sat there until its own read timeout expired. Loop
// until everything is written or the socket fails.
// Closing client connections without leaving this side lingering.
//
// The listener holds its port with SO_EXCLUSIVEADDRUSE, and Winsock does not
// let another exclusive socket bind that port "until the original connection
// becomes inactive". Whichever side closes a TCP connection first keeps it in
// TIME_WAIT afterwards, and this server used to close every connection first
// (closesocket right after the response). After a restart of x64dbg the new
// server could therefore fail to bind 8765 for minutes, and the bridge had no
// server at all.
//
// So the server no longer closes first:
//   * a connection it served waits for the client to close (the response
//     carries Connection: close, so a well-behaved client does so as soon as
//     it has read it), and only then closes its own end. A client that is
//     still reading when the wait ends gets an ordinary graceful close, never
//     a reset: a reset discards response bytes the stack has not sent yet,
//     which on a slow link is the tail of a large reply. Any lingering state
//     that leaves behind is what the bounded bind retry is for;
//   * a connection it refuses before serving anything is reset (SO_LINGER 0),
//     which leaves no TIME_WAIT on this side and has no data to lose.

// Reset the connection: nothing lingers on this side.
static void AbortConnection(SOCKET sock) {
    linger hardClose = {};
    hardClose.l_onoff = 1;
    hardClose.l_linger = 0;
    setsockopt(sock, SOL_SOCKET, SO_LINGER, (const char*)&hardClose, sizeof(hardClose));
    closesocket(sock);
}

// After a response: let the client close first, bounded so a client that
// never closes cannot hold the single-threaded server.
static const unsigned long long CLIENT_CLOSE_WAIT_MS = 5000;

static void CloseServedConnection(SOCKET sock) {
    int pollTimeout = 100;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&pollTimeout, sizeof(pollTimeout));
    const unsigned long long deadline = GetTickCount64() + CLIENT_CLOSE_WAIT_MS;
    char discard[1024];
    while (GetTickCount64() < deadline) {
        const int got = recv(sock, discard, sizeof(discard), 0);
        if (got == 0) {
            break;  // the client closed first: the lingering state is on its side
        }
        if (got == SOCKET_ERROR && WSAGetLastError() != WSAETIMEDOUT) {
            break;  // reset or other failure: nothing left to wait for
        }
    }
    // Graceful in every case (default linger): bytes still queued are sent
    // before the FIN.
    closesocket(sock);
}

// Is something accepting connections on this address right now? Used to tell
// a port held by another live listener (fail now: waiting will not help) from
// one held only by a previous instance's closing connections (worth waiting).
static bool SomethingIsListening(const sockaddr_in& address) {
    SOCKET probe = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (probe == INVALID_SOCKET) {
        return false;
    }
    u_long nonBlocking = 1;
    ioctlsocket(probe, FIONBIO, &nonBlocking);
    bool listening = false;
    if (connect(probe, (const sockaddr*)&address, sizeof(address)) == 0) {
        listening = true;
    } else if (WSAGetLastError() == WSAEWOULDBLOCK) {
        fd_set writable;
        FD_ZERO(&writable);
        FD_SET(probe, &writable);
        fd_set failed;
        FD_ZERO(&failed);
        FD_SET(probe, &failed);
        timeval wait = {0, 500000};
        if (select(0, nullptr, &writable, &failed, &wait) > 0 &&
            FD_ISSET(probe, &writable)) {
            listening = true;
        }
    }
    AbortConnection(probe);
    return listening;
}

static bool SendAll(SOCKET sock, const char* data, size_t length) {
    size_t sent = 0;
    while (sent < length) {
        size_t remaining = length - sent;
        const size_t sendMax = (size_t)0x7FFFFFFF;  // send() takes an int length
        int chunk = (remaining > sendMax) ? (int)sendMax : (int)remaining;
        int written = send(sock, data + sent, chunk, 0);
        if (written == SOCKET_ERROR) {
            Log("Send failed after %zu/%zu bytes: %d", sent, length, WSAGetLastError());
            return false;
        }
        if (written <= 0) {
            Log("Send made no progress after %zu/%zu bytes", sent, length);
            return false;
        }
        sent += (size_t)written;
    }
    return true;
}

// Simple HTTP response builder
std::string BuildHTTPResponse(int statusCode, const std::string& statusText,
                               const std::string& contentType, const std::string& body) {
    std::string response = "HTTP/1.1 " + std::to_string(statusCode) + " " + statusText + "\r\n";
    response += "Content-Type: " + contentType + "\r\n";
    response += "Content-Length: " + std::to_string(body.size()) + "\r\n";
    // No Access-Control-Allow-Origin. There is no browser client for this API,
    // so the wildcard that used to be here granted nothing legitimate -- while
    // inviting exactly the cross-origin access HostAllowed now refuses. It was
    // on every response including the 401, and would have become reachable the
    // moment someone added Access-Control-Allow-Headers to the preflight.
    response += "Connection: close\r\n";
    response += "\r\n";
    response += body;
    return response;
}

// Whether the request currently being handled presented a valid token. Read by
// the accept loop to decide whether the peer earns a throttle strike, and by
// HandleHTTPRequest to decide the priority of its completion event. Plain
// global for the same single-connection reason as g_currentRequestId.
static bool g_requestAuthenticated = false;

// Method and path of that request, set only once it has authenticated, so its
// completion event says what was called: request.received also carries them,
// but is low priority and stops being written past the log's soft cap.
static std::string g_authenticatedMethod;
static std::string g_authenticatedPath;

// The body a POST actually carries: exactly Content-Length bytes after the
// header terminator, or nothing when Content-Length is absent. The accept loop
// can read past Content-Length (its header-phase recv takes up to 8 KiB), and
// those extra bytes used to be forwarded to the plugin as part of the body.
static std::string ExtractDeclaredBody(const std::string& request) {
    const size_t headerEnd = request.find("\r\n\r\n");
    if (headerEnd == std::string::npos) {
        return std::string();
    }
    bool found = false;
    size_t contentLength = 0;
    std::string value;
    if (FindHeaderValue(request, "Content-Length", value)) {
        found = true;
        contentLength = static_cast<size_t>(strtoull(value.c_str(), nullptr, 10));
    }
    if (!found) {
        return std::string();
    }
    const size_t bodyStart = headerEnd + 4;
    const size_t available = request.size() - bodyStart;
    return request.substr(bodyStart, contentLength < available ? contentLength : available);
}

// Build the pipe request from the endpoint's type and the client's JSON body.
//
// The body used to be spliced in unexamined: everything after its first '{'
// was appended to "{\"type\":N,", whatever preceded that brace was silently
// dropped, and a body that was not an object at all still went through. The
// plugin now parses strictly and refuses duplicate keys (so a body carrying its
// own "type" is refused rather than resolved), and this side refuses anything
// that is not a single JSON object before it reaches the pipe.
static bool BuildPluginRequest(int requestType, const std::string& body,
                               std::string& outRequest) {
    size_t begin = 0;
    size_t end = body.size();
    while (begin < end && (body[begin] == ' ' || body[begin] == '\t' ||
                           body[begin] == '\r' || body[begin] == '\n')) begin++;
    while (end > begin && (body[end - 1] == ' ' || body[end - 1] == '\t' ||
                           body[end - 1] == '\r' || body[end - 1] == '\n')) end--;

    const std::string typeField = "{\"type\":" + std::to_string(requestType);
    if (begin == end) {
        outRequest = typeField + "}";
        return true;
    }
    if (body[begin] != '{' || body[end - 1] != '}') {
        return false;
    }
    // Inner content between the braces, trimmed: empty means "{}".
    size_t innerBegin = begin + 1;
    size_t innerEnd = end - 1;
    while (innerBegin < innerEnd && (body[innerBegin] == ' ' || body[innerBegin] == '\t' ||
                                     body[innerBegin] == '\r' || body[innerBegin] == '\n')) {
        innerBegin++;
    }
    if (innerBegin == innerEnd) {
        outRequest = typeField + "}";
        return true;
    }
    outRequest = typeField + "," + body.substr(innerBegin, end - innerBegin);
    return true;
}

// HTTP request handler
static std::string HandleHTTPRequestInner(const std::string& request) {
    // Parse HTTP method and path
    size_t methodEnd = request.find(' ');
    if (methodEnd == std::string::npos) {
        return BuildHTTPResponse(400, "Bad Request", "text/plain", "Invalid HTTP request");
    }

    std::string method = request.substr(0, methodEnd);
    size_t pathEnd = request.find(' ', methodEnd + 1);
    if (pathEnd == std::string::npos) {
        return BuildHTTPResponse(400, "Bad Request", "text/plain", "Invalid HTTP request");
    }

    std::string path = request.substr(methodEnd + 1, pathEnd - methodEnd - 1);

    // Correlates every event this request produces. Without it a pipe error or
    // a slow response cannot be attributed to the call that caused it.
    const unsigned long long reqId = ActivityLog::NextRequestId();
    const unsigned long long reqStartMs = ActivityLog::NowMs();
    g_currentRequestId = reqId;

    // Low priority: emitted before the token is checked, so an unauthenticated
    // peer can produce any number of these.
    ActivityLog::Event("request.received", ActivityLog::LOW_PRIORITY)
        .Num("id", static_cast<long long>(reqId))
        .Str("method", method)
        .Str("path", path)
        .Num("req_bytes", static_cast<long long>(request.size()));

    Log("HTTP %s %s", method.c_str(), path.c_str());

    // Host and Origin BEFORE the token, cheapest and least secret-dependent
    // first -- the same order the Python gate uses. This is the DNS-rebinding
    // control: a browser on any host that can resolve a name to this address
    // would otherwise be able to drive the debugger through a page the operator
    // never visited. A missing Host is allowed through to the token check
    // (HTTP/2 clients send :authority instead); a present one must match.
    // A duplicate Host is refused rather than resolved. See
    // Listener::CountHeaderOccurrences for why: in the supported deployment
    // where a TLS terminator fronts a loopback listener, a gate that decides on
    // the first value while the proxy decided on the last is a gate that can be
    // walked past.
    if (Listener::CountHeaderOccurrences(request, "Host") > 1 ||
        Listener::CountHeaderOccurrences(request, "Origin") > 1) {
        Log("Rejecting request with a duplicated Host or Origin header");
        ActivityLog::Event("header.duplicated", ActivityLog::LOW_PRIORITY)
            .Num("id", static_cast<long long>(reqId));
        return BuildHTTPResponse(400, "Bad Request", "application/json",
                                 "{\"error\":\"Duplicate Host or Origin header\"}");
    }

    std::string hostHeader;
    if (FindHeaderValue(request, "Host", hostHeader) &&
        !Listener::HostAllowed(g_listener, hostHeader)) {
        Log("Rejecting request for Host '%s': not an address this listener "
            "answers for (add it with --allow-host)", hostHeader.c_str());
        ActivityLog::Event("host.rejected", ActivityLog::LOW_PRIORITY)
            .Num("id", static_cast<long long>(reqId))
            .Str("host", hostHeader);
        // The body says only what was refused: echoing the Host back would turn
        // a denial into an oracle.
        return BuildHTTPResponse(400, "Bad Request", "application/json",
                                 "{\"error\":\"Host not allowed\"}");
    }

    // Exact origin: scheme, host AND port must be this listener's own. Host
    // alone let a page on any other localhost port through (review finding I1).
    std::string originHeader;
    if (FindHeaderValue(request, "Origin", originHeader)) {
        if (!Listener::OriginAllowed(g_listener, originHeader)) {
            Log("Rejecting cross-origin request (Origin '%s')", originHeader.c_str());
            ActivityLog::Event("origin.rejected", ActivityLog::LOW_PRIORITY)
                .Num("id", static_cast<long long>(reqId))
                .Str("origin", originHeader);
            return BuildHTTPResponse(400, "Bad Request", "application/json",
                                     "{\"error\":\"Origin not allowed\"}");
        }
    }

    // Validate authentication. OPTIONS used to be exempt, to serve a CORS
    // preflight; with CORS gone there is no preflight to serve and no reason
    // for an unauthenticated method.
    if (!ValidateAuthHeader(request)) {
        Log("Authentication failed for %s %s", method.c_str(), path.c_str());
        ActivityLog::Event("auth.failed", ActivityLog::LOW_PRIORITY)
            .Num("id", static_cast<long long>(reqId))
            .Str("method", method)
            .Str("path", path)
            .Num("ms", static_cast<long long>(ActivityLog::NowMs() - reqStartMs));
        // The id is deliberately left set: HandleHTTPRequest clears it after
        // emitting request.completed. Clearing it here logged every auth
        // failure as id:0, so the 401 could not be tied back to the
        // request.received that produced it -- exactly the correlation an
        // auth problem needs.
        return BuildHTTPResponse(401, "Unauthorized", "application/json",
                                "{\"error\":\"Invalid or missing authentication token\"}");
    }
    g_requestAuthenticated = true;
    g_authenticatedMethod = method;
    g_authenticatedPath = path;

    // Handle GET /health
    if (method == "GET" && path == "/health") {
        return BuildHTTPResponse(200, "OK", "application/json",
                                "{\"status\":\"ok\",\"message\":\"Obsidian server running\"}");
    }

    // Extract request body for POST requests: exactly what Content-Length
    // declared, never the bytes that happened to arrive after it.
    std::string requestBody;
    if (method == "POST") {
        requestBody = ExtractDeclaredBody(request);
    }

    // Map endpoint URL to request type number
    int requestType = -1;

    // P0 Handlers (Implemented)
    if (path == "/api/status") {
        requestType = 1;  // GET_STATE
    } else if (path == "/api/registers") {
        requestType = 5;  // GET_REGISTERS
    } else if (path == "/api/step_into") {
        requestType = 10;  // STEP_INTO
    } else if (path == "/api/step_over") {
        requestType = 11;  // STEP_OVER
    } else if (path == "/api/step_out") {
        requestType = 12;  // STEP_OUT
    } else if (path == "/api/memory/read") {
        requestType = 3;  // READ_MEMORY
    } else if (path == "/api/breakpoint/set") {
        requestType = 20;  // SET_BREAKPOINT

    // Core Functionality (Not Yet Implemented)
    } else if (path == "/api/command") {
        requestType = 16;  // EXECUTE_COMMAND
    } else if (path == "/api/load") {
        requestType = 2;  // LOAD_BINARY
    } else if (path == "/api/run") {
        requestType = 8;  // RUN
    } else if (path == "/api/pause") {
        requestType = 9;  // PAUSE
    } else if (path == "/api/memory/write") {
        requestType = 4;  // WRITE_MEMORY
    } else if (path == "/api/register/set") {
        requestType = 6;  // SET_REGISTER

    // Breakpoints (Not Yet Implemented)
    } else if (path == "/api/breakpoint/delete") {
        requestType = 21;  // DELETE_BREAKPOINT
    } else if (path == "/api/breakpoint/list") {
        requestType = 22;  // LIST_BREAKPOINTS
    } else if (path == "/api/breakpoint/hardware") {
        requestType = 30;  // SET_HARDWARE_BREAKPOINT
    } else if (path == "/api/breakpoint/memory") {
        requestType = 31;  // SET_MEMORY_BREAKPOINT
    } else if (path == "/api/breakpoint/memory/delete") {
        requestType = 32;  // DELETE_MEMORY_BREAKPOINT

    // Analysis Tools (Not Yet Implemented)
    } else if (path == "/api/disassemble") {
        requestType = 7;  // DISASSEMBLE
    } else if (path == "/api/stack") {
        requestType = 13;  // GET_STACK
    } else if (path == "/api/modules") {
        requestType = 14;  // GET_MODULES
    } else if (path == "/api/threads") {
        requestType = 15;  // GET_THREADS
    } else if (path == "/api/instruction") {
        requestType = 40;  // GET_INSTRUCTION
    } else if (path == "/api/evaluate") {
        requestType = 41;  // EVALUATE_EXPRESSION

    // Memory Tools (Not Yet Implemented)
    } else if (path == "/api/memory/map") {
        requestType = 50;  // GET_MEMORY_MAP
    } else if (path == "/api/memory/info") {
        requestType = 51;  // GET_MEMORY_INFO
    } else if (path == "/api/memory/dump") {
        requestType = 52;  // DUMP_MEMORY
    } else if (path == "/api/memory/search") {
        requestType = 53;  // SEARCH_MEMORY

    // Module Tools (Not Yet Implemented)
    } else if (path == "/api/module/imports") {
        requestType = 60;  // GET_MODULE_IMPORTS
    } else if (path == "/api/module/exports") {
        requestType = 61;  // GET_MODULE_EXPORTS

    // Comments (Not Yet Implemented)
    } else if (path == "/api/comment/set") {
        requestType = 70;  // SET_COMMENT
    } else if (path == "/api/comment/get") {
        requestType = 71;  // GET_COMMENT

    // Advanced Control (Not Yet Implemented)
    } else if (path == "/api/skip") {
        requestType = 80;  // SKIP_INSTRUCTION
    } else if (path == "/api/run_until_return") {
        requestType = 81;  // RUN_UNTIL_RETURN
    } else if (path == "/api/hide_debugger") {
        requestType = 90;  // HIDE_DEBUGGER

    // Wait/Synchronization (Phase 1)
    } else if (path == "/api/wait/paused") {
        requestType = 91;  // WAIT_PAUSED
    } else if (path == "/api/wait/running") {
        requestType = 92;  // WAIT_RUNNING
    } else if (path == "/api/wait/debugging") {
        requestType = 93;  // WAIT_DEBUGGING

    // Symbol resolution
    } else if (path == "/api/resolve") {
        requestType = 95;  // RESOLVE_SYMBOL

    // Events
    } else if (path == "/api/events") {
        requestType = 100;  // GET_EVENTS
    } else if (path == "/api/events/clear") {
        requestType = 101;  // CLEAR_EVENTS
    } else if (path == "/api/events/status") {
        requestType = 102;  // GET_EVENT_STATUS

    // Memory Allocation (Phase 3)
    } else if (path == "/api/memory/alloc") {
        requestType = 110;  // VIRT_ALLOC
    } else if (path == "/api/memory/free") {
        requestType = 111;  // VIRT_FREE
    } else if (path == "/api/memory/protect") {
        requestType = 112;  // VIRT_PROTECT
    } else if (path == "/api/memory/set") {
        requestType = 113;  // MEM_SET
    } else if (path == "/api/memory/check") {
        requestType = 114;  // CHECK_VALID_PTR

    // Enhanced Breakpoints (Phase 3)
    } else if (path == "/api/breakpoint/toggle") {
        requestType = 120;  // TOGGLE_BREAKPOINT
    } else if (path == "/api/breakpoint/hardware/delete") {
        requestType = 121;  // DELETE_HARDWARE_BREAKPOINT
    } else if (path == "/api/breakpoint/hardware/toggle") {
        requestType = 122;  // TOGGLE_HARDWARE_BREAKPOINT
    } else if (path == "/api/breakpoint/memory/toggle") {
        requestType = 123;  // TOGGLE_MEMORY_BREAKPOINT
    } else if (path == "/api/breakpoint/list/all") {
        requestType = 124;  // LIST_ALL_BREAKPOINTS

    // Phase 4: Tracing
    } else if (path == "/api/trace/start") {
        requestType = 130;  // START_TRACE
    } else if (path == "/api/trace/stop") {
        requestType = 131;  // STOP_TRACE
    } else if (path == "/api/trace/data") {
        requestType = 132;  // GET_TRACE_DATA
    } else if (path == "/api/trace/clear") {
        requestType = 133;  // CLEAR_TRACE
    } else if (path == "/api/api_breakpoint") {
        requestType = 134;  // SET_API_BREAKPOINT
    } else if (path == "/api/api_log") {
        requestType = 135;  // GET_API_LOG
    } else if (path == "/api/api_log/clear") {
        requestType = 136;  // CLEAR_API_LOG

    // Phase 4: String & Pattern Search
    } else if (path == "/api/strings") {
        requestType = 140;  // FIND_STRINGS
    } else if (path == "/api/pattern") {
        requestType = 141;  // PATTERN_SCAN
    } else if (path == "/api/xor") {
        requestType = 142;  // XOR_DECRYPT

    // Phase 4: References & Analysis
    } else if (path == "/api/references") {
        requestType = 145;  // FIND_REFERENCES
    } else if (path == "/api/callstack/detailed") {
        requestType = 146;  // GET_CALL_STACK_DETAILED

    // Phase 5: Anti-Debug Bypass
    } else if (path == "/api/antidebug/peb") {
        requestType = 150;  // HIDE_DEBUG_PEB
    } else if (path == "/api/antidebug/full") {
        requestType = 151;  // HIDE_DEBUG_FULL
    } else if (path == "/api/antidebug/status") {
        requestType = 152;  // GET_ANTI_DEBUG_STATUS
    } else if (path == "/api/antidebug/patch") {
        requestType = 153;  // PATCH_DBG_CHECK

    // Phase 6: Code Coverage
    } else if (path == "/api/coverage/start") {
        requestType = 160;  // START_COVERAGE
    } else if (path == "/api/coverage/stop") {
        requestType = 161;  // STOP_COVERAGE
    } else if (path == "/api/coverage/data") {
        requestType = 162;  // GET_COVERAGE_DATA
    } else if (path == "/api/coverage/clear") {
        requestType = 163;  // CLEAR_COVERAGE
    } else if (path == "/api/coverage/stats") {
        requestType = 164;  // GET_COVERAGE_STATS
    } else if (path == "/api/coverage/export") {
        requestType = 165;  // EXPORT_COVERAGE

    // Thread control
    } else if (path == "/api/thread/switch") {
        requestType = 170;  // SWITCH_THREAD
    } else if (path == "/api/thread/suspend") {
        requestType = 171;  // SUSPEND_THREAD
    } else if (path == "/api/thread/resume") {
        requestType = 172;  // RESUME_THREAD
    } else if (path == "/api/thread/suspend_all") {
        requestType = 173;  // SUSPEND_ALL_THREADS
    } else if (path == "/api/thread/resume_all") {
        requestType = 174;  // RESUME_ALL_THREADS
    }

    // If we have a valid endpoint, build request and forward to plugin
    if (requestType != -1) {
        // Build JSON request with type field
        std::string pluginRequest;
        if (!BuildPluginRequest(requestType, requestBody, pluginRequest)) {
            return BuildHTTPResponse(400, "Bad Request", "application/json",
                                     "{\"error\":\"Request body must be a JSON object\"}");
        }

        // Forward to plugin via Named Pipe
        std::string pipeResponse;
        if (g_pipeClient.SendRequest(pluginRequest, pipeResponse)) {
            return BuildHTTPResponse(200, "OK", "application/json", pipeResponse);
        } else {
            return BuildHTTPResponse(500, "Internal Server Error", "application/json",
                                   "{\"error\":\"Failed to communicate with x64dbg plugin\"}");
        }
    }

    return BuildHTTPResponse(404, "Not Found", "text/plain", "Endpoint not found");
}

// HTTP Server implementation
// Wraps the handler so every return path produces one request.completed
// event. Instrumenting the eight returns individually would work until someone
// adds a ninth.
std::string HandleHTTPRequest(const std::string& request) {
    g_currentRequestId = 0;
    g_requestAuthenticated = false;
    const unsigned long long startMs = ActivityLog::NowMs();

    std::string response = HandleHTTPRequestInner(request);

    // Status comes back out of the response line ("HTTP/1.1 200 OK"), which is
    // the only place it exists by this point.
    long long status = 0;
    size_t firstSpace = response.find(' ');
    if (firstSpace != std::string::npos) {
        status = atoi(response.c_str() + firstSpace + 1);
    }

    {
        // Named, not a temporary, so the fields can be conditional; it is
        // written when this scope ends.
        ActivityLog::Event completed("request.completed",
                                     g_requestAuthenticated ? ActivityLog::NORMAL_PRIORITY
                                                            : ActivityLog::LOW_PRIORITY);
        completed.Num("id", static_cast<long long>(g_currentRequestId));
        if (g_requestAuthenticated) {
            completed.Str("method", g_authenticatedMethod).Str("path", g_authenticatedPath);
        }
        completed.Num("status", status)
            .Num("resp_bytes", static_cast<long long>(response.size()))
            .Num("ms", static_cast<long long>(ActivityLog::NowMs() - startMs));
    }

    g_currentRequestId = 0;
    return response;
}

// Format a host-order IPv4 address for a log line.
//
// Not inet_ntoa: that is deprecated and trips C4996, which ci.yml promotes to
// an error. Not InetNtopA either -- it would pull in another header for four
// integers and a format string.
static std::string FormatIPv4(uint32_t hostOrder) {
    char text[16];
    snprintf(text, sizeof(text), "%u.%u.%u.%u",
             (hostOrder >> 24) & 0xFFu, (hostOrder >> 16) & 0xFFu,
             (hostOrder >> 8) & 0xFFu, hostOrder & 0xFFu);
    return std::string(text);
}

// One accepted connection, plaintext or TLS.
//
// Recv and Send keep recv()/send() semantics exactly -- a positive byte count,
// 0 for an orderly close, SOCKET_ERROR for a failure -- so the request-reading
// loop below did not have to change when TLS was added. That loop is the
// audited one (the F-19 header, body and deadline bounds), and rewriting it to
// suit a new transport is how those bounds would have been lost.
class Connection {
public:
    Connection(SOCKET socket, Tls::Channel* tls) : m_socket(socket), m_tls(tls) {}

    int Recv(char* buffer, int length) {
        if (m_tls != nullptr) {
            return m_tls->Read(buffer, length);
        }
        return recv(m_socket, buffer, length, 0);
    }

    bool Send(const char* data, size_t length) {
        if (m_tls != nullptr) {
            return m_tls->Write(data, length);
        }
        return SendAll(m_socket, data, length);
    }

private:
    SOCKET m_socket;
    Tls::Channel* m_tls;
};

bool StartHTTPServer(const Listener::Options& options) {
    Log("Starting HTTP server: %s", Listener::Describe(options).c_str());

    // TLS credentials BEFORE the socket. A certificate that cannot be used is a
    // start-up refusal; acquiring it after bind would leave a listening socket
    // behind on the way out, and on a non-loopback bind would briefly listen
    // without the TLS that made the bind permissible in the first place.
    Tls::ServerCredentials credentials;
    if (options.TlsEnabled()) {
        if (!credentials.Acquire(options.tlsCertThumbprint, options.machineStore,
                                 options.MutualTls())) {
            Log("Refusing to start: TLS was requested but the certificate named by "
                "--tls-cert-thumbprint could not be used");
            return false;
        }
    }

    // Create listening socket
    SOCKET listenSocket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listenSocket == INVALID_SOCKET) {
        Log("Failed to create socket: %d", WSAGetLastError());
        return false;
    }

    // Exclusive use of the port (review finding M4).
    //
    // This used to set SO_REUSEADDR. On Windows that does not mean "rebind
    // after TIME_WAIT" as it does on POSIX: it marks the port SHAREABLE, after
    // which a socket from any process -- including one running as a different
    // user -- may bind the same address and port, and which socket receives
    // each connection is undefined. On the plaintext loopback default that let
    // another local account take the bridge's connection and read its bearer
    // token. Microsoft's guidance is that every server sets
    // SO_EXCLUSIVEADDRUSE. Refuse to start if it cannot be set.
    int optval = 1;
    if (setsockopt(listenSocket, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                   (const char*)&optval, sizeof(optval)) == SOCKET_ERROR) {
        Log("Refusing to start: SO_EXCLUSIVEADDRUSE failed (%d)", WSAGetLastError());
        closesocket(listenSocket);
        return false;
    }

    // Set socket to non-blocking mode for accept() timeout
    u_long mode = 1;
    ioctlsocket(listenSocket, FIONBIO, &mode);

    // Bind the address the policy resolved. Loopback unless --bind said
    // otherwise, and ParseOptions has already refused a wildcard, a
    // non-loopback bind without TLS, and anything it could not classify.
    //
    // The address is built from Listener::ParseIPv4 rather than inet_addr on
    // purpose: inet_addr accepts forms the policy does not ("0" is 0.0.0.0,
    // "127.1" is loopback, "0177.0.0.1" is octal), so letting it parse the
    // string here would mean the thing that classifies the bind and the thing
    // that performs it could disagree. They now read the same parser.
    uint32_t bindAddr = 0;
    if (!Listener::ParseIPv4(options.bind, bindAddr)) {
        Log("Refusing to bind: '%s' is not a dotted-quad IPv4 address",
            options.bind.c_str());
        closesocket(listenSocket);
        return false;
    }

    sockaddr_in serverAddr = {};
    serverAddr.sin_family = AF_INET;
    serverAddr.sin_addr.s_addr = htonl(bindAddr);
    serverAddr.sin_port = htons(static_cast<unsigned short>(options.port));

    // Retry while the address is in use, for a bounded time. Connections from
    // a previous server instance (one killed mid-request, or a build before
    // the close changes above) keep an exclusively-held port unbindable until
    // they become inactive, which on Windows can take a couple of minutes.
    // Failing at once left a restarted x64dbg with no bridge; anything other
    // than "in use" still fails immediately.
    const unsigned long long bindGiveUpAt = GetTickCount64() + BIND_RETRY_MS;
    bool reportedWait = false;
    while (bind(listenSocket, (sockaddr*)&serverAddr, sizeof(serverAddr)) == SOCKET_ERROR) {
        const int bindError = WSAGetLastError();
        if (bindError != WSAEADDRINUSE || GetTickCount64() >= bindGiveUpAt) {
            Log("Failed to bind to %s:%d: %d", options.bind.c_str(), options.port,
                bindError);
            closesocket(listenSocket);
            return false;
        }
        // A live listener will still be there in 130 s: fail now, so the
        // plugin's start-up check sees the exit instead of a server that is
        // alive but not listening.
        if (SomethingIsListening(serverAddr)) {
            Log("Failed to bind to %s:%d: another process is listening on it",
                options.bind.c_str(), options.port);
            closesocket(listenSocket);
            return false;
        }
        if (!reportedWait) {
            Log("%s:%d is still in use (a previous server's connections may still be "
                "closing); retrying for up to %llu s", options.bind.c_str(),
                options.port, BIND_RETRY_MS / 1000);
            reportedWait = true;
        }
        Sleep(2000);
    }

    // Listen for connections
    if (listen(listenSocket, SOMAXCONN) == SOCKET_ERROR) {
        Log("Failed to listen: %d", WSAGetLastError());
        closesocket(listenSocket);
        return false;
    }

    Log("HTTP server listening on %s", Listener::Describe(options).c_str());
    Log("Press Ctrl+C to stop server");

    // Failure counts per remote peer; see Listener::PeerThrottle.
    static Listener::PeerThrottle throttle;

    // Accept and handle connections
    while (true) {
        sockaddr_in clientAddr = {};
        int clientAddrLen = sizeof(clientAddr);

        // Use select() for timeout on accept
        fd_set readfds;
        FD_ZERO(&readfds);
        FD_SET(listenSocket, &readfds);

        timeval timeout = {1, 0};  // 1 second timeout
        int selectResult = select(0, &readfds, nullptr, nullptr, &timeout);

        if (selectResult == SOCKET_ERROR) {
            Log("Select failed: %d", WSAGetLastError());
            break;
        }

        if (selectResult == 0) {
            // Timeout - periodically check if plugin is still alive. A failed
            // ping first gets one reconnect: a framing error resets the pipe
            // rather than killing it, so only a plugin that is really gone
            // (x64dbg exited, plugin unloaded) ends the server.
            std::string response;
            if (!g_pipeClient.SendRequest("{\"type\":99}", response)) {
                if (!g_pipeClient.Reconnect() ||
                    !g_pipeClient.SendRequest("{\"type\":99}", response)) {
                    Log("Lost connection to plugin, exiting...");
                    break;
                }
                Log("Plugin pipe re-established after a failed health check");
            }
            continue;
        }

        // Accept new connection
        SOCKET clientSocket = accept(listenSocket, (sockaddr*)&clientAddr, &clientAddrLen);
        if (clientSocket == INVALID_SOCKET) {
            int error = WSAGetLastError();
            if (error != WSAEWOULDBLOCK) {
                Log("Accept failed: %d", error);
            }
            continue;
        }

        // The client allowlist is checked HERE: before the TLS handshake, before
        // a single byte of HTTP is parsed, and before the token is compared. A
        // peer outside it costs one accept and one close, and never reaches any
        // of this server's parsing surface.
        const uint32_t peerAddr = ntohl(clientAddr.sin_addr.s_addr);
        if (!Listener::ClientAllowed(options, peerAddr)) {
            const std::string peer = FormatIPv4(peerAddr);
            Log("Refusing connection from %s: not in --allow-client", peer.c_str());
            ActivityLog::Event("client.rejected", ActivityLog::LOW_PRIORITY).Str("peer", peer);
            AbortConnection(clientSocket);
            continue;
        }

        // Review finding M6: one connection is served at a time, so a peer
        // that keeps failing (slow handshake, dribbled headers, wrong token)
        // could hold the bridge back to back. Repeat offenders are turned away
        // here, before they cost a handshake. Loopback is exempt -- see
        // Listener::PeerThrottle.
        if (!throttle.Allowed(peerAddr, GetTickCount64())) {
            AbortConnection(clientSocket);
            continue;
        }

        // Set client socket to blocking mode
        mode = 0;
        ioctlsocket(clientSocket, FIONBIO, &mode);

        // Set receive timeout (5 seconds)
        int recvTimeout = 5000;
        setsockopt(clientSocket, SOL_SOCKET, SO_RCVTIMEO, (const char*)&recvTimeout, sizeof(recvTimeout));

        // Set send timeout (5 seconds)
        int sendTimeout = 5000;
        setsockopt(clientSocket, SOL_SOCKET, SO_SNDTIMEO, (const char*)&sendTimeout, sizeof(sendTimeout));

        // TLS, when configured, before any HTTP exists. The channel is declared
        // unconditionally and costs nothing unused -- it reserves its buffers in
        // Handshake, not in its constructor -- which keeps it alive for exactly
        // the scope the connection is handled in.
        Tls::Channel tlsChannel(clientSocket);
        Tls::Channel* tls = nullptr;
        if (options.TlsEnabled()) {
            if (!tlsChannel.Handshake(credentials, options.MutualTls(),
                                      options.tlsClientCaThumbprint)) {
                ActivityLog::Event("tls.handshake_failed", ActivityLog::LOW_PRIORITY)
                    .Str("peer", FormatIPv4(peerAddr));
                throttle.RecordFailure(peerAddr, GetTickCount64());
                AbortConnection(clientSocket);
                continue;
            }
            tls = &tlsChannel;
        }
        Connection conn(clientSocket, tls);

        // Read HTTP request - loop until we have the full body.
        // See the F-19 block above for what each bound here is defending.
        std::string request;
        std::string earlyReject;  // non-empty => respond with this and close
        {
            const unsigned long long requestStart = GetTickCount64();
            const unsigned long long deadline = requestStart + REQUEST_DEADLINE_MS;
            // The header section of a legitimate request arrives in one or two
            // segments; it gets a much shorter budget than the body, so a peer
            // that connects and says nothing costs seconds, not the full
            // request deadline.
            const unsigned long long headerDeadline = requestStart + HEADER_DEADLINE_MS;
            // The TLS channel loops recv() internally, so the deadline checks
            // in this block cannot see a peer that drips bytes inside one
            // conn.Recv(). Hand the channel the HEADER deadline first, and the
            // whole-request deadline only once the headers are in (below), so
            // the shorter header budget holds on both transports: giving the
            // channel the 15 s deadline here let a TLS peer dribble its
            // headers for three times as long as a plaintext one.
            if (tls != nullptr) {
                tls->SetDeadline(headerDeadline);
            }
            char buffer[8192];

            // Phase 1: read until the header terminator, bounded by
            // MAX_HEADER_SIZE and by the wall-clock deadline.
            size_t headerEnd = std::string::npos;
            while (true) {
                headerEnd = request.find("\r\n\r\n");
                if (headerEnd != std::string::npos) break;

                if (request.size() > MAX_HEADER_SIZE) {
                    Log("Rejecting request: header section exceeds %zu bytes", MAX_HEADER_SIZE);
                    earlyReject = BuildHTTPResponse(431, "Request Header Fields Too Large",
                                                    "application/json",
                                                    "{\"error\":\"Header section too large\"}");
                    break;
                }
                if (GetTickCount64() >= headerDeadline) {
                    Log("Rejecting request: deadline expired while reading headers");
                    earlyReject = BuildHTTPResponse(408, "Request Timeout", "application/json",
                                                    "{\"error\":\"Request timed out\"}");
                    break;
                }

                int bytesRead = conn.Recv(buffer, sizeof(buffer));
                if (bytesRead == 0) {
                    break;  // peer closed; request stays incomplete and is dropped
                }
                if (bytesRead == SOCKET_ERROR) {
                    Log("Recv failed: %d", WSAGetLastError());
                    break;
                }
                request.append(buffer, bytesRead);
            }

            // Phase 2: read exactly as much body as the (now bounded)
            // Content-Length declares. The body gets the rest of the
            // whole-request budget, on the TLS channel too.
            if (tls != nullptr) {
                tls->SetDeadline(deadline);
            }
            if (earlyReject.empty() && headerEnd != std::string::npos) {
                bool haveContentLength = false;
                size_t contentLength = 0;
                if (!ParseContentLength(request, haveContentLength, contentLength)) {
                    earlyReject = BuildHTTPResponse(413, "Payload Too Large", "application/json",
                                                    "{\"error\":\"Invalid or oversized Content-Length\"}");
                } else if (haveContentLength) {
                    const size_t bodyStart = headerEnd + 4;
                    // All size_t: no signed comparison that can flip past 2 GiB.
                    //
                    // There is deliberately NO second body-size check in this
                    // loop. ParseContentLength already refused anything above
                    // MAX_CONTENT_LENGTH, and the recv below never reads past
                    // contentLength, so a check here could not fire -- it was
                    // dead code advertising a bound it did not enforce, which
                    // is the same "guard reporting coverage it does not have"
                    // problem fixed elsewhere in this branch. The cap lives in
                    // ParseContentLength; that is the single place to change it.
                    while (request.size() - bodyStart < contentLength) {
                        if (GetTickCount64() >= deadline) {
                            Log("Rejecting request: deadline expired while reading body");
                            earlyReject = BuildHTTPResponse(408, "Request Timeout", "application/json",
                                                            "{\"error\":\"Request timed out\"}");
                            break;
                        }

                        size_t remaining = contentLength - (request.size() - bodyStart);
                        int want = (remaining < sizeof(buffer)) ? (int)remaining : (int)sizeof(buffer);
                        int bytesRead = conn.Recv(buffer, want);
                        if (bytesRead == 0) {
                            break;  // peer closed mid-body
                        }
                        if (bytesRead == SOCKET_ERROR) {
                            Log("Recv failed: %d", WSAGetLastError());
                            break;
                        }
                        request.append(buffer, bytesRead);
                    }
                }
            }
        }

        if (!earlyReject.empty()) {
            // Rejected before authentication and before any parsing of the
            // request. Answer, then close -- never fall through to the handler.
            conn.Send(earlyReject.c_str(), earlyReject.size());
            throttle.RecordFailure(peerAddr, GetTickCount64());
        } else if (!request.empty()) {
            // Handle request and send response
            std::string response = HandleHTTPRequest(request);
            conn.Send(response.c_str(), response.size());
            if (g_requestAuthenticated) {
                throttle.RecordSuccess(peerAddr);
            } else {
                throttle.RecordFailure(peerAddr, GetTickCount64());
            }
        } else {
            // Connected and closed (or timed out) without a request.
            throttle.RecordFailure(peerAddr, GetTickCount64());
        }

        if (tls != nullptr) {
            // close_notify, so the peer sees a clean shutdown rather than a
            // truncation it is right to treat as an attack.
            tlsChannel.Shutdown();
        }
        CloseServedConnection(clientSocket);
    }

    closesocket(listenSocket);
    return true;
}

int main(int argc, char* argv[]) {
    // Initialize file-based logging (persists even if console is unavailable)
    InitLogging();

    // The listener policy decides everything about where this binds, and it
    // decides it BEFORE the activity log is opened, Winsock starts or the pipe
    // is dialled. A refused configuration must cost nothing and leave nothing
    // behind: there is no point creating a log directory on the way out.
    //
    // Exit code 2, not 1: the plugin distinguishes "the server could not be
    // configured" (a flag it passed is wrong, and retrying will not help) from
    // "the server ran and stopped" (exit 1), which it already reports as a pipe
    // or port problem.
    std::string optionError;
    if (!Listener::ParseOptions(argc, argv, g_listener, optionError)) {
        Log("Refusing to start: %s", optionError.c_str());
        Log("%s", Listener::UsageText());
        if (g_logFile) fclose(g_logFile);
        return 2;
    }

    // Opened before anything that can fail, so a start-up failure is itself
    // recorded rather than leaving an empty folder. The listener description
    // goes into server.start so a log can be tied to the configuration that
    // produced it -- a LAN-exposed run must not read like the loopback default.
    const std::string listenerDescription = Listener::Describe(g_listener);
    ActivityLog::Init(g_exeDir, OBSIDIAN_SERVER_VERSION, g_listener.port,
                      listenerDescription.c_str());

    Log("Obsidian HTTP Server starting: %s", listenerDescription.c_str());

    // Initialize Winsock
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        Log("WSAStartup failed: %d", GetLastError());
        ActivityLog::Shutdown(false, "WSAStartup failed");
        if (g_logFile) fclose(g_logFile);
        return 1;
    }

    // Connect to plugin via Named Pipe -- the per-session name and owning PID
    // the plugin passed, when it passed them.
    g_pipeClient.Configure(g_listener.pipeName, g_listener.pluginPid);
    if (!g_pipeClient.Connect()) {
        Log("Failed to connect to plugin - make sure x64dbg is running with plugin loaded");
        ActivityLog::Shutdown(false, "pipe connect failed");
        WSACleanup();
        if (g_logFile) fclose(g_logFile);
        return 1;
    }

    // Load authentication token - REQUIRED for security
    if (!LoadAuthToken()) {
        Log("ERROR: Could not load auth token - refusing to start without authentication");
        Log("Make sure the x64dbg plugin is loaded and has generated the token file.");
        ActivityLog::Shutdown(false, "auth token unavailable");
        g_pipeClient.Disconnect();
        WSACleanup();
        if (g_logFile) fclose(g_logFile);
        return 1;
    }

    // Start HTTP server
    bool success = StartHTTPServer(g_listener);

    if (!success) {
        Log("HTTP server failed to start - check whether %s:%d is already in use",
            g_listener.bind.c_str(), g_listener.port);
    }

    // Cleanup
    Log("Server shutting down (success=%d)", success);
    ActivityLog::Shutdown(success, success ? "normal shutdown" : "http server failed to start");
    g_pipeClient.Disconnect();
    WSACleanup();
    if (g_logFile) fclose(g_logFile);

    return success ? 0 : 1;
}
