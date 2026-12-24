#include "backend_tunnel.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <utility>
#include <vector>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "bcrypt.lib")

namespace backend_tunnel {

namespace {

int64_t now_unix_sec() {
    using namespace std::chrono;
    return duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
}

int64_t now_mono_ms() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

bool gen_random(uint8_t* out, size_t len) {
    return BCryptGenRandom(nullptr, out, ULONG(len),
                           BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}

class WsaScope {
public:
    WsaScope() {
        std::lock_guard<std::mutex> lk(mu_);
        if(refs_++ == 0) {
            WSADATA wsa{};
            ok_ = (WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
        }
    }
    ~WsaScope() {
        std::lock_guard<std::mutex> lk(mu_);
        if(--refs_ == 0) WSACleanup();
    }
private:
    static std::mutex mu_;
    static int        refs_;
    static bool       ok_;
};
std::mutex WsaScope::mu_;
int        WsaScope::refs_ = 0;
bool       WsaScope::ok_   = false;

}

namespace codec {

void put_u32_be(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(uint8_t(v >> 24));
    out.push_back(uint8_t(v >> 16));
    out.push_back(uint8_t(v >> 8));
    out.push_back(uint8_t(v));
}

void put_u64_be(std::vector<uint8_t>& out, uint64_t v) {
    for(int s = 56; s >= 0; s -= 8) out.push_back(uint8_t(v >> s));
}

uint32_t read_u32_be(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

uint64_t read_u64_be(const uint8_t* p) {
    uint64_t v = 0;
    for(int i = 0; i < 8; ++i) v = (v << 8) | uint64_t(p[i]);
    return v;
}

bool hmac_sha256(const std::vector<uint8_t>& key,
                 const uint8_t* data, size_t len,
                 std::array<uint8_t, 32>& out) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    if(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM,
                                    nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0) {
        return false;
    }
    bool ok = false;
    BCRYPT_HASH_HANDLE h = nullptr;
    if(BCryptCreateHash(alg, &h, nullptr, 0, const_cast<PUCHAR>(key.data()), ULONG(key.size()), 0) == 0) {
        if(BCryptHashData(h, const_cast<PUCHAR>(data), ULONG(len), 0) == 0 && BCryptFinishHash(h, out.data(), ULONG(out.size()), 0) == 0) {
            ok = true;
        }

        BCryptDestroyHash(h);
    }

    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

std::vector<uint8_t> build_hello(const std::vector<uint8_t>& shared_secret, int64_t unix_ts, const uint8_t nonce[16]) {
    std::vector<uint8_t> signed_region;
    signed_region.reserve(8 + 16);
    put_u64_be(signed_region, uint64_t(unix_ts));
    signed_region.insert(signed_region.end(), nonce, nonce + 16);

    std::array<uint8_t, 32> mac{};
    if(!hmac_sha256(shared_secret, signed_region.data(), signed_region.size(), mac)) {
        return {};
    }

    std::vector<uint8_t> hello;
    hello.reserve(kHelloBytes);
    put_u32_be(hello, kMagic);
    put_u64_be(hello, uint64_t(unix_ts));

    hello.insert(hello.end(), nonce, nonce + 16);
    hello.insert(hello.end(), mac.begin(), mac.end());
    return hello;
}

std::vector<uint8_t> build_challenge_response(const std::vector<uint8_t>& shared_secret, const uint8_t server_nonce[16]) {
    std::array<uint8_t, 32> mac{};
    if(!hmac_sha256(shared_secret, server_nonce, 16, mac)) {
        return {};
    }

    return std::vector<uint8_t>(mac.begin(), mac.end());
}

void encode_frame_header(uint8_t out[kFrameHeaderBytes], const FrameHeader& h) {
    out[0] = uint8_t(h.stream_id >> 24);
    out[1] = uint8_t(h.stream_id >> 16);
    out[2] = uint8_t(h.stream_id >> 8);
    out[3] = uint8_t(h.stream_id);
    out[4] = uint8_t(h.kind);
    out[5] = uint8_t(h.len >> 24);
    out[6] = uint8_t(h.len >> 16);
    out[7] = uint8_t(h.len >> 8);
    out[8] = uint8_t(h.len);
}

bool decode_frame_header(const uint8_t in[kFrameHeaderBytes], FrameHeader& out) {
    out.stream_id = read_u32_be(in);
    out.kind = FrameKind(in[4]);
    out.len = read_u32_be(in + 5);
    return out.len <= kMaxFramePayload;
}

}

const char* state_name(State s) {
    switch(s) {
        case State::Disconnected: return "disconnected";
        case State::Connecting:   return "connecting";
        case State::Handshaking:  return "handshaking";
        case State::Authed:       return "authed";
        case State::Reconnecting: return "reconnecting";
        case State::Stopped:      return "stopped";
    }

    return "unknown";
}

std::string Config::validate() const {
    if(host.empty())                 return "host is empty";
    if(port == 0)                    return "port is zero";
    if(shared_secret.empty())        return "shared_secret is empty";
    if(session_token.empty())        return "session_token is empty";
    if(connect_timeout_ms == 0)      return "connect_timeout_ms is zero";
    if(reconnect_base_ms == 0)       return "reconnect_base_ms is zero";
    if(reconnect_max_ms < reconnect_base_ms) return "reconnect_max_ms < reconnect_base_ms";
    if(keepalive_interval_ms == 0)   return "keepalive_interval_ms is zero";
    if(default_request_timeout_ms == 0) return "default_request_timeout_ms is zero";
    return {};
}

namespace {

class PlainTransport final : public ITransport {
public:
    PlainTransport() = default;
    ~PlainTransport() override { close(); }

    bool connect(const std::string& host, uint16_t port, uint32_t timeout_ms) override {
        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_protocol = IPPROTO_TCP;

        char port_str[8];
        std::snprintf(port_str, sizeof(port_str), "%u", unsigned(port));

        addrinfo* res = nullptr;
        if(getaddrinfo(host.c_str(), port_str, &hints, &res) != 0) {
            return false;
        }

        SOCKET s = INVALID_SOCKET;
        for(addrinfo* ai = res; ai; ai = ai->ai_next) {
            s = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
            if(s == INVALID_SOCKET) continue;

            DWORD tmo = timeout_ms;
            ::setsockopt(s, SOL_SOCKET, SO_RCVTIMEO,
                         reinterpret_cast<const char*>(&tmo), sizeof(tmo));
            ::setsockopt(s, SOL_SOCKET, SO_SNDTIMEO,
                         reinterpret_cast<const char*>(&tmo), sizeof(tmo));
            BOOL nodelay = TRUE;
            ::setsockopt(s, IPPROTO_TCP, TCP_NODELAY,
                         reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));

            if(::connect(s, ai->ai_addr, int(ai->ai_addrlen)) == 0) break;
            ::closesocket(s);
            s = INVALID_SOCKET;
        }
        freeaddrinfo(res);

        if(s == INVALID_SOCKET) return false;
        sock_ = s;
        return true;
    }

    bool read_exact(uint8_t* buf, size_t len) override {
        timed_out_ = false;
        size_t got = 0;
        while(got < len) {
            int n = ::recv(sock_, reinterpret_cast<char*>(buf + got),
                           int(len - got), 0);
            if(n > 0) {
                got += size_t(n);
                continue;
            }
            if(n == 0) return false;
            if(WSAGetLastError() == WSAETIMEDOUT) timed_out_ = true;
            return false;
        }
        return true;
    }

    bool write_all(const uint8_t* buf, size_t len) override {
        size_t sent = 0;
        while(sent < len) {
            int n = ::send(sock_, reinterpret_cast<const char*>(buf + sent),
                           int(len - sent), 0);
            if(n <= 0) return false;
            sent += size_t(n);
        }
        return true;
    }

    void set_read_timeout(uint32_t ms) override {
        if(sock_ == INVALID_SOCKET) return;
        DWORD tmo = ms;
        ::setsockopt(sock_, SOL_SOCKET, SO_RCVTIMEO,
                     reinterpret_cast<const char*>(&tmo), sizeof(tmo));
    }

    bool timed_out() const override { return timed_out_; }

    void close() override {
        if(sock_ != INVALID_SOCKET) {
            ::shutdown(sock_, SD_BOTH);
            ::closesocket(sock_);
            sock_ = INVALID_SOCKET;
        }
    }

private:
    WsaScope wsa_{};
    SOCKET   sock_ = INVALID_SOCKET;
    bool     timed_out_ = false;
};

}

std::unique_ptr<ITransport> make_plain_transport() {
    return std::make_unique<PlainTransport>();
}

Tunnel::Tunnel() = default;

Tunnel::~Tunnel() {
    stop();
}

void Tunnel::set_push_handler(PushHandler h) { on_push_ = std::move(h); }
void Tunnel::set_state_handler(StateHandler h) { on_state_ = std::move(h); }

std::string Tunnel::start(Config cfg) {
    if(worker_.joinable()) return "tunnel already running";
    std::string err = cfg.validate();
    if(!err.empty()) return err;

    cfg_ = std::move(cfg);
    stop_.store(false);
    next_stream_.store(1);
    worker_ = std::thread([this] { worker_main(); });
    return {};
}

void Tunnel::stop() {
    stop_.store(true);
    {
        std::lock_guard<std::mutex> lk(write_mu_);
        if(active_) active_->close();
    }
    if(worker_.joinable()) worker_.join();
    fail_all_pending(ReqError::Disconnected);
    set_state(State::Stopped);
}

void Tunnel::set_state(State s) {
    state_.store(s, std::memory_order_release);
    if(on_state_) on_state_(s);
}

void Tunnel::worker_main() {
    uint32_t backoff = cfg_.reconnect_base_ms;

    while(!stop_.load()) {
        std::unique_ptr<ITransport> transport =
            (cfg_.transport == TransportKind::Tls)
                ? make_tls_transport(cfg_.tls_verify_peer)
                : make_plain_transport();

        if(!transport) {
            set_state(State::Reconnecting);
            std::this_thread::sleep_for(std::chrono::milliseconds(backoff));
            backoff = (std::min)(backoff * 2, cfg_.reconnect_max_ms);
            continue;
        }

        set_state(State::Connecting);
        if(!transport->connect(cfg_.host, cfg_.port, cfg_.connect_timeout_ms)) {
            set_state(State::Reconnecting);
            std::this_thread::sleep_for(std::chrono::milliseconds(backoff));
            backoff = (std::min)(backoff * 2, cfg_.reconnect_max_ms);
            continue;
        }

        set_state(State::Handshaking);
        if(!run_handshake(*transport)) {
            stats_.handshake_failures.fetch_add(1);
            transport->close();
            set_state(State::Reconnecting);
            std::this_thread::sleep_for(std::chrono::milliseconds(backoff));
            backoff = (std::min)(backoff * 2, cfg_.reconnect_max_ms);
            continue;
        }

        backoff = cfg_.reconnect_base_ms;
        {
            std::lock_guard<std::mutex> lk(write_mu_);
            active_ = transport.get();
        }
        set_state(State::Authed);

        pump(*transport);

        {
            std::lock_guard<std::mutex> lk(write_mu_);
            active_ = nullptr;
            transport->close();
        }
        fail_all_pending(ReqError::Disconnected);

        if(!stop_.load()) {
            stats_.reconnects.fetch_add(1);
            set_state(State::Reconnecting);
        }
    }
}

bool Tunnel::run_handshake(ITransport& t) {
    t.set_read_timeout(cfg_.connect_timeout_ms);

    uint8_t nonce[16];
    if(!gen_random(nonce, sizeof(nonce))) return false;

    std::vector<uint8_t> hello =
        codec::build_hello(cfg_.shared_secret, now_unix_sec(), nonce);
    if(hello.size() != kHelloBytes) return false;
    if(!t.write_all(hello.data(), hello.size())) return false;

    uint8_t server_nonce[kChallengeBytes];
    if(!t.read_exact(server_nonce, sizeof(server_nonce))) return false;

    std::vector<uint8_t> resp =
        codec::build_challenge_response(cfg_.shared_secret, server_nonce);
    if(resp.size() != kResponseBytes) return false;
    if(!t.write_all(resp.data(), resp.size())) return false;

    std::vector<uint8_t> tok;
    tok.reserve(4 + cfg_.session_token.size());
    codec::put_u32_be(tok, uint32_t(cfg_.session_token.size()));
    tok.insert(tok.end(), cfg_.session_token.begin(), cfg_.session_token.end());
    if(!t.write_all(tok.data(), tok.size())) return false;

    uint8_t status = 0xFF;
    if(!t.read_exact(&status, 1)) return false;
    return status == 0x00;
}

void Tunnel::pump(ITransport& t) {
    t.set_read_timeout(cfg_.keepalive_interval_ms);

    uint8_t hdr[kFrameHeaderBytes];
    while(!stop_.load()) {
        if(!t.read_exact(hdr, sizeof(hdr))) {
            if(t.timed_out()) {
                send_frame(kKeepaliveStreamId, FrameKind::Keepalive, nullptr, 0);
                sweep_timeouts(now_mono_ms());
                continue;
            }
            return;
        }

        codec::FrameHeader fh{};
        if(!codec::decode_frame_header(hdr, fh)) return;

        std::vector<uint8_t> payload(fh.len);
        if(fh.len && !t.read_exact(payload.data(), fh.len)) return;

        stats_.frames_recv.fetch_add(1);

        switch(fh.kind) {
            case FrameKind::Response: {
                ResponseHandler cb;
                {
                    std::lock_guard<std::mutex> lk(pending_mu_);
                    auto it = pending_.find(fh.stream_id);
                    if(it != pending_.end()) {
                        cb = std::move(it->second.cb);
                        pending_.erase(it);
                    }
                }
                if(cb) {
                    stats_.responses_matched.fetch_add(1);
                    cb(ReqError::Ok, payload.data(), fh.len);
                }
                break;
            }
            case FrameKind::Push:
                if(on_push_) on_push_(fh.stream_id, payload.data(), fh.len);
                break;
            case FrameKind::Keepalive:
            case FrameKind::Request:
                break;
            case FrameKind::Close:
                return;
        }

        sweep_timeouts(now_mono_ms());
    }
}

bool Tunnel::send_frame(uint32_t stream_id, FrameKind kind, const uint8_t* data, uint32_t len) {
    if(state_.load(std::memory_order_acquire) != State::Authed) return false;
    if(len > kMaxFramePayload) return false;

    std::vector<uint8_t> frame;
    frame.reserve(kFrameHeaderBytes + len);
    uint8_t hdr[kFrameHeaderBytes];
    codec::encode_frame_header(hdr, {stream_id, kind, len});
    frame.insert(frame.end(), hdr, hdr + kFrameHeaderBytes);
    if(len) frame.insert(frame.end(), data, data + len);

    std::lock_guard<std::mutex> lk(write_mu_);
    if(!active_) return false;
    if(!active_->write_all(frame.data(), frame.size())) return false;
    stats_.frames_sent.fetch_add(1);
    return true;
}

uint32_t Tunnel::send_request(const uint8_t* body, uint32_t len, ResponseHandler cb, uint32_t timeout_ms) {
    if(state_.load(std::memory_order_acquire) != State::Authed) {
        if(cb) cb(ReqError::Disconnected, nullptr, 0);
        return 0;
    }

    uint32_t sid = next_stream_.fetch_add(2, std::memory_order_relaxed);
    if(sid == 0) sid = next_stream_.fetch_add(2, std::memory_order_relaxed);

    uint32_t tmo = timeout_ms ? timeout_ms : cfg_.default_request_timeout_ms;
    {
        std::lock_guard<std::mutex> lk(pending_mu_);
        pending_[sid] = Pending{std::move(cb), now_mono_ms() + int64_t(tmo)};
    }

    if(!send_frame(sid, FrameKind::Request, body, len)) {
        ResponseHandler failed;
        {
            std::lock_guard<std::mutex> lk(pending_mu_);
            auto it = pending_.find(sid);
            if(it != pending_.end()) {
                failed = std::move(it->second.cb);
                pending_.erase(it);
            }
        }

        if(failed) failed(ReqError::Disconnected, nullptr, 0);
        return 0;
    }

    stats_.requests_sent.fetch_add(1);
    return sid;
}

void Tunnel::sweep_timeouts(int64_t now_ms) {
    std::vector<ResponseHandler> expired;
    {
        std::lock_guard<std::mutex> lk(pending_mu_);
        for(auto it = pending_.begin(); it != pending_.end();) {
            if(it->second.deadline_ms <= now_ms) {
                expired.push_back(std::move(it->second.cb));
                it = pending_.erase(it);
            } else {
                ++it;
            }
        }
    }

    for(auto& cb : expired) {
        stats_.requests_timed_out.fetch_add(1);
        if(cb) cb(ReqError::Timeout, nullptr, 0);
    }
}

void Tunnel::fail_all_pending(ReqError err) {
    std::map<uint32_t, Pending> drained;
    {
        std::lock_guard<std::mutex> lk(pending_mu_);
        drained.swap(pending_);
    }

    for(auto& [sid, p] : drained) {
        (void)sid;
        if(p.cb) p.cb(err, nullptr, 0);
    }
}

} // namespace backend_tunnel
