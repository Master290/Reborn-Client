#pragma once

/* Tunnel wire protocol. All integers are big-endian.

   Message    Direction         Size  Fields
   HELLO      client -> server   60   magic(4) timestamp(8) nonce(16) hmac(32)
   CHALLENGE  server -> client   16   nonce(16)
   RESPONSE   client -> server   32   hmac(32)
   TOKEN      client -> server   var  length(4) token(length)
   STATUS     server -> client   1    status(1), zero on success
   FRAME      either direction   var  stream(4) kind(1) length(4) payload(length)

 The HELLO and RESPONSE HMACs are HMAC-SHA256 over the preceding fields,
 keyed by the shared secret. The token is an Ed25519-signed session token. */

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace backend_tunnel {

constexpr uint32_t kMagic               = 0xC0DEFACEu;
constexpr int64_t  kTimestampWindowSec  = 30;
constexpr uint32_t kMaxFramePayload     = 1u << 20;
constexpr size_t   kHelloBytes          = 60;
constexpr size_t   kChallengeBytes      = 16;
constexpr size_t   kResponseBytes       = 32;
constexpr size_t   kFrameHeaderBytes    = 9;
constexpr uint32_t kKeepaliveStreamId   = 0;

enum class FrameKind : uint8_t {
    Request   = 0x01,
    Response  = 0x02,
    Push      = 0x03,
    Keepalive = 0x04,
    Close     = 0xFF,
};

enum class State : uint8_t {
    Disconnected = 0,
    Connecting   = 1,
    Handshaking  = 2,
    Authed       = 3,
    Reconnecting = 4,
    Stopped      = 5,
};

const char* state_name(State s);

namespace codec {

void put_u32_be(std::vector<uint8_t>& out, uint32_t v);
void put_u64_be(std::vector<uint8_t>& out, uint64_t v);
uint32_t read_u32_be(const uint8_t* p);
uint64_t read_u64_be(const uint8_t* p);

bool hmac_sha256(const std::vector<uint8_t>& key, const uint8_t* data, size_t len, std::array<uint8_t, 32>& out);
std::vector<uint8_t> build_hello(const std::vector<uint8_t>& shared_secret, int64_t unix_ts, const uint8_t nonce[16]);
std::vector<uint8_t> build_challenge_response(const std::vector<uint8_t>& shared_secret, const uint8_t server_nonce[16]);

struct FrameHeader {
    uint32_t  stream_id = 0;
    FrameKind kind = FrameKind::Request;
    uint32_t  len = 0;
};

void encode_frame_header(uint8_t out[kFrameHeaderBytes], const FrameHeader& h);

bool decode_frame_header(const uint8_t in[kFrameHeaderBytes], FrameHeader& out);

} // namespace codec

// Byte transport used by the tunnel. Implementations are safe for one reader thread and one writer thread operating concurrently.
class ITransport {
public:
    virtual ~ITransport() = default;
    virtual bool connect(const std::string& host, uint16_t port, uint32_t timeout_ms) = 0;
    virtual bool read_exact(uint8_t* buf, size_t len) = 0;
    virtual bool write_all(const uint8_t* buf, size_t len) = 0;
    virtual void set_read_timeout(uint32_t ms) = 0;
    virtual bool timed_out() const = 0;
    virtual void close() = 0;
};

enum class TransportKind : uint8_t { Plain = 0, Tls = 1 };

std::unique_ptr<ITransport> make_plain_transport();

// Creates the Schannel TLS transport. Returns nullptr when TLS is unavailable.
std::unique_ptr<ITransport> make_tls_transport(bool verify_peer = true);

struct Config {
    std::string          host;
    uint16_t             port = 0;
    TransportKind        transport = TransportKind::Tls;
    bool                 tls_verify_peer = true;
    std::vector<uint8_t> shared_secret;
    std::vector<uint8_t> session_token;
    uint32_t             connect_timeout_ms = 5000;
    uint32_t             reconnect_base_ms = 500;
    uint32_t             reconnect_max_ms = 15000;
    uint32_t             keepalive_interval_ms = 20000;
    uint32_t             default_request_timeout_ms = 10000;

    // Returns an empty string when valid, otherwise a description of the fault.
    std::string validate() const;
};

struct Stats {
    std::atomic<uint64_t> frames_sent{0};
    std::atomic<uint64_t> frames_recv{0};
    std::atomic<uint64_t> requests_sent{0};
    std::atomic<uint64_t> responses_matched{0};
    std::atomic<uint64_t> requests_timed_out{0};
    std::atomic<uint64_t> reconnects{0};
    std::atomic<uint64_t> handshake_failures{0};
};

enum class ReqError : uint8_t { Ok = 0, Timeout = 1, Disconnected = 2 };

// Callbacks are invoked on the tunnel worker thread and must not block.
using ResponseHandler = std::function<void(ReqError err,
                                           const uint8_t* data, uint32_t len)>;
using PushHandler = std::function<void(uint32_t stream_id,
                                       const uint8_t* data, uint32_t len)>;
using StateHandler = std::function<void(State)>;

// Maintains a single authenticated connection on a worker thread, reconnecting as needed, and correlates each request with its response.
class Tunnel {
public:
    Tunnel();
    ~Tunnel();

    Tunnel(const Tunnel&) = delete;
    Tunnel& operator=(const Tunnel&) = delete;

    // Validates the configuration and starts the worker. Returns an empty string on success, otherwise the reason it could not start.
    std::string start(Config cfg);

    void set_push_handler(PushHandler h);
    void set_state_handler(StateHandler h);

    // Stops the worker, fails any outstanding requests, and closes the link.
    void stop();

    // Sends a request and invokes cb on response and returns stream ID or 0 if disconnected. Zero timeout uses the default.
    uint32_t send_request(const uint8_t* body, uint32_t len, ResponseHandler cb, uint32_t timeout_ms = 0);

    // Sends a single frame. Returns false when the tunnel is not connected or the payload exceeds the maximum frame size.
    bool send_frame(uint32_t stream_id, FrameKind kind, const uint8_t* data, uint32_t len);

    State state() const { return state_.load(std::memory_order_acquire); }
    const Stats& stats() const { return stats_; }

private:
    struct Pending {
        ResponseHandler cb;
        int64_t         deadline_ms = 0;
    };

    void worker_main();
    bool run_handshake(ITransport& t);
    void pump(ITransport& t);
    void set_state(State s);
    void fail_all_pending(ReqError err);
    void sweep_timeouts(int64_t now_ms);

    Config                      cfg_{};
    PushHandler                 on_push_{};
    StateHandler                on_state_{};

    std::atomic<State>          state_{State::Disconnected};
    std::atomic<bool>           stop_{false};
    std::thread                 worker_{};

    std::mutex                  write_mu_;
    ITransport*                 active_{nullptr};

    std::mutex                  pending_mu_;
    std::map<uint32_t, Pending> pending_;
    std::atomic<uint32_t>       next_stream_{1};

    Stats                       stats_{};
};

} // namespace backend_tunnel
