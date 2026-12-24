#include "backend_tunnel.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
// winternl.h provides UNICODE_STRING, which schannel.h uses but does not include under MinGW.
#include <winternl.h>
#define SCHANNEL_USE_BLACKLISTS
#include <schannel.h>
#include <sspi.h>
#include <wincrypt.h>

#include <algorithm>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "secur32.lib")
#pragma comment(lib, "crypt32.lib")

namespace backend_tunnel {

namespace {

std::wstring widen(const std::string& s) {
    if(s.empty()) return std::wstring();
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), nullptr, 0);
    std::wstring w(size_t(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), w.data(), n);
    return w;
}

bool send_all_raw(SOCKET s, const uint8_t* buf, size_t len) {
    size_t sent = 0;
    while(sent < len) {
        int n = ::send(s, reinterpret_cast<const char*>(buf + sent), int(len - sent), 0);
        if(n <= 0) return false;
        sent += size_t(n);
    }

    return true;
}

constexpr size_t kIoChunk = 16384;

class SchannelTransport final : public ITransport {
public:
    explicit SchannelTransport(bool verify_peer) : verify_peer_(verify_peer) {
        WSADATA wsa{};
        wsa_ok_ = (WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    }

    ~SchannelTransport() override {
        close();
        if(wsa_ok_) WSACleanup();
    }

    bool connect(const std::string& host, uint16_t port, uint32_t timeout_ms) override {
        if(!wsa_ok_) return false;
        host_ = host;
        if(!tcp_connect(host, port, timeout_ms)) return false;
        if(!acquire_credentials()) { close(); return false; }
        if(!client_handshake()) { close(); return false; }
        if(verify_peer_ && !verify_certificate()) { close(); return false; }
        if(QueryContextAttributesW(&ctx_, SECPKG_ATTR_STREAM_SIZES, &sizes_) != SEC_E_OK) {
            close();
            return false;
        }

        have_ctx_ = true;
        return true;
    }

    bool read_exact(uint8_t* buf, size_t len) override {
        size_t got = 0;
        while(got < len) {
            if(!plaintext_.empty()) {
                size_t take = (std::min)(len - got, plaintext_.size());
                std::memcpy(buf + got, plaintext_.data(), take);
                plaintext_.erase(plaintext_.begin(), plaintext_.begin() + take);
                got += take;
                continue;
            }

            if(!decrypt_more()) return false;
        }

        return true;
    }

    bool write_all(const uint8_t* buf, size_t len) override {
        if(!have_ctx_) return false;

        const size_t max_chunk = sizes_.cbMaximumMessage;
        size_t off = 0;
        std::vector<uint8_t> rec;

        while(off < len) {
            size_t chunk = (std::min)(len - off, max_chunk);
            rec.resize(sizes_.cbHeader + chunk + sizes_.cbTrailer);
            std::memcpy(rec.data() + sizes_.cbHeader, buf + off, chunk);

            size_t total;
            {
                std::lock_guard<std::mutex> lk(sspi_mu_);
                SecBuffer sb[4];
                sb[0].BufferType = SECBUFFER_STREAM_HEADER;
                sb[0].cbBuffer   = sizes_.cbHeader;
                sb[0].pvBuffer   = rec.data();
                sb[1].BufferType = SECBUFFER_DATA;
                sb[1].cbBuffer   = ULONG(chunk);
                sb[1].pvBuffer   = rec.data() + sizes_.cbHeader;
                sb[2].BufferType = SECBUFFER_STREAM_TRAILER;
                sb[2].cbBuffer   = sizes_.cbTrailer;
                sb[2].pvBuffer   = rec.data() + sizes_.cbHeader + chunk;
                sb[3].BufferType = SECBUFFER_EMPTY;
                sb[3].cbBuffer   = 0;
                sb[3].pvBuffer   = nullptr;
                SecBufferDesc desc{ SECBUFFER_VERSION, 4, sb };

                if(EncryptMessage(&ctx_, 0, &desc, 0) != SEC_E_OK) return false;
                total = size_t(sb[0].cbBuffer) + sb[1].cbBuffer + sb[2].cbBuffer;
            }

            if(!send_all_raw(sock_, rec.data(), total)) return false;
            off += chunk;
        }
        return true;
    }

    void set_read_timeout(uint32_t ms) override {
        if(sock_ == INVALID_SOCKET) return;

        DWORD tmo = ms;
        setsockopt(sock_, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tmo), sizeof(tmo));
    }

    bool timed_out() const override {
        bool v = timed_out_;
        timed_out_ = false;
        return v;
    }

    void close() override {
        if(have_ctx_) {
            DeleteSecurityContext(&ctx_);
            have_ctx_ = false;
        }

        if(have_cred_) {
            FreeCredentialsHandle(&cred_);
            have_cred_ = false;
        }

        if(sock_ != INVALID_SOCKET) {
            closesocket(sock_);
            sock_ = INVALID_SOCKET;
        }

        plaintext_.clear();
        enc_leftover_.clear();
    }

private:
    bool tcp_connect(const std::string& host, uint16_t port, uint32_t timeout_ms) {
        addrinfo hints{};
        hints.ai_family   = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_protocol = IPPROTO_TCP;
        char port_str[8];
        _snprintf_s(port_str, sizeof(port_str), "%u", port);

        addrinfo* res = nullptr;
        if(getaddrinfo(host.c_str(), port_str, &hints, &res) != 0) return false;

        for(addrinfo* ai = res; ai; ai = ai->ai_next) {
            SOCKET s = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
            if(s == INVALID_SOCKET) continue;
            DWORD tmo = timeout_ms;
            setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tmo), sizeof(tmo));
            setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tmo), sizeof(tmo));

            BOOL nd = TRUE;
            setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nd), sizeof(nd));

            if(::connect(s, ai->ai_addr, int(ai->ai_addrlen)) == 0) {
                sock_ = s;
                break;
            }

            closesocket(s);
        }

        freeaddrinfo(res);
        return sock_ != INVALID_SOCKET;
    }

    bool acquire_credentials() {
        SCHANNEL_CRED sc{};
        sc.dwVersion = SCHANNEL_CRED_VERSION;
        sc.dwFlags   = SCH_CRED_NO_DEFAULT_CREDS;
        if(verify_peer_) {
            sc.dwFlags |= SCH_CRED_AUTO_CRED_VALIDATION |
                SCH_USE_STRONG_CRYPTO;
        } else {
            sc.dwFlags |= SCH_CRED_MANUAL_CRED_VALIDATION;
        }

        TimeStamp ts{};
        SECURITY_STATUS ss = AcquireCredentialsHandleW(
            nullptr, const_cast<SEC_WCHAR*>(UNISP_NAME_W), SECPKG_CRED_OUTBOUND,
            nullptr, &sc, nullptr, nullptr, &cred_, &ts);

        have_cred_ = (ss == SEC_E_OK);
        return have_cred_;
    }

    bool client_handshake() {
        std::wstring target = widen(host_);
        const DWORD req = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT |
                          ISC_REQ_CONFIDENTIALITY | ISC_REQ_ALLOCATE_MEMORY |
                          ISC_REQ_STREAM;

        std::vector<uint8_t> in_buf;
        bool first = true;
        SECURITY_STATUS ss = SEC_I_CONTINUE_NEEDED;

        for(;;) {
            SecBuffer outb{};
            outb.BufferType = SECBUFFER_TOKEN;
            SecBufferDesc outd{ SECBUFFER_VERSION, 1, &outb };

            SecBuffer inb[2]{};
            inb[0].BufferType = SECBUFFER_TOKEN;
            inb[0].pvBuffer   = in_buf.data();
            inb[0].cbBuffer   = ULONG(in_buf.size());
            inb[1].BufferType = SECBUFFER_EMPTY;
            SecBufferDesc ind{ SECBUFFER_VERSION, 2, inb };

            DWORD out_flags = 0;
            TimeStamp ts{};
            ss = InitializeSecurityContextW(
                &cred_, first ? nullptr : &ctx_,
                const_cast<SEC_WCHAR*>(target.c_str()), req, 0,
                SECURITY_NATIVE_DREP, first ? nullptr : &ind, 0,
                first ? &ctx_ : nullptr, &outd, &out_flags, &ts);
            first = false;

            if(ss == SEC_E_OK || ss == SEC_I_CONTINUE_NEEDED ||
                FAILED(ss) == FALSE) {
                if(outb.cbBuffer != 0 && outb.pvBuffer) {
                    bool sent = send_all_raw(sock_, static_cast<uint8_t*>(outb.pvBuffer), outb.cbBuffer);
                    FreeContextBuffer(outb.pvBuffer);

                    if(!sent) return false;
                }
            }

            if(ss == SEC_E_OK) {
                if(inb[1].BufferType == SECBUFFER_EXTRA && inb[1].cbBuffer) {
                    size_t used = in_buf.size() - inb[1].cbBuffer;
                    enc_leftover_.assign(in_buf.begin() + used, in_buf.end());
                }

                return true;
            }

            if(ss == SEC_E_INCOMPLETE_MESSAGE || ss == SEC_I_CONTINUE_NEEDED) {
                if(ss == SEC_I_CONTINUE_NEEDED &&
                    inb[1].BufferType == SECBUFFER_EXTRA && inb[1].cbBuffer) {
                    std::vector<uint8_t> extra(in_buf.end() - inb[1].cbBuffer, in_buf.end());
                    in_buf.swap(extra);
                } else if(ss == SEC_I_CONTINUE_NEEDED) {
                    in_buf.clear();
                }

                uint8_t tmp[kIoChunk];
                int n = ::recv(sock_, reinterpret_cast<char*>(tmp), int(sizeof(tmp)), 0);
                if(n <= 0) return false;

                in_buf.insert(in_buf.end(), tmp, tmp + n);
                continue;
            }
            return false;
        }
    }

    bool verify_certificate() {
        PCCERT_CONTEXT cert = nullptr;
        if(QueryContextAttributesW(&ctx_, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &cert) != SEC_E_OK || !cert) {
            return false;
        }

        std::wstring whost = widen(host_);
        SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl{};
        ssl.cbSize           = sizeof(ssl);
        ssl.dwAuthType       = AUTHTYPE_SERVER;
        ssl.pwszServerName   = whost.data();

        CERT_CHAIN_POLICY_PARA pol{};
        pol.cbSize           = sizeof(pol);
        pol.pvExtraPolicyPara = &ssl;

        CERT_CHAIN_POLICY_STATUS st{};
        st.cbSize = sizeof(st);

        CERT_CHAIN_PARA cp{};
        cp.cbSize = sizeof(cp);
        PCCERT_CHAIN_CONTEXT chain = nullptr;
        bool ok = false;
        if(CertGetCertificateChain(nullptr, cert, nullptr, cert->hCertStore, &cp, 0, nullptr, &chain)) {
            if(CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chain, &pol, &st)) {
                ok = (st.dwError == 0);
            }

            CertFreeCertificateChain(chain);
        }

        CertFreeCertificateContext(cert);
        return ok;
    }

    bool decrypt_more() {
        for(;;) {
            if(!enc_leftover_.empty()) {
                SECURITY_STATUS ss;
                bool produced = false;
                {
                    std::lock_guard<std::mutex> lk(sspi_mu_);
                    SecBuffer sb[4]{};
                    sb[0].BufferType = SECBUFFER_DATA;
                    sb[0].pvBuffer   = enc_leftover_.data();
                    sb[0].cbBuffer   = ULONG(enc_leftover_.size());
                    sb[1].BufferType = SECBUFFER_EMPTY;
                    sb[2].BufferType = SECBUFFER_EMPTY;
                    sb[3].BufferType = SECBUFFER_EMPTY;
                    SecBufferDesc desc{ SECBUFFER_VERSION, 4, sb };

                    ss = DecryptMessage(&ctx_, &desc, 0, nullptr);
                    if(ss == SEC_E_OK) {
                        std::vector<uint8_t> extra;
                        for(int i = 1; i < 4; ++i) {
                            if(sb[i].BufferType == SECBUFFER_DATA && sb[i].cbBuffer) {
                                auto* p = static_cast<uint8_t*>(sb[i].pvBuffer);
                                plaintext_.insert(plaintext_.end(), p, p + sb[i].cbBuffer);
                            } else if(sb[i].BufferType == SECBUFFER_EXTRA && sb[i].cbBuffer) {
                                auto* p = static_cast<uint8_t*>(sb[i].pvBuffer);
                                extra.assign(p, p + sb[i].cbBuffer);
                            }
                        }

                        enc_leftover_.swap(extra);
                        produced = !plaintext_.empty();
                    }
                }

                if(ss == SEC_E_OK) {
                    if(produced) return true;
                    continue;
                }

                if(ss == SEC_I_CONTEXT_EXPIRED) {
                    return false;
                }

                if(ss == SEC_I_RENEGOTIATE) {
                    if(!renegotiate()) return false;
                    continue;
                }

                if(ss != SEC_E_INCOMPLETE_MESSAGE) return false;
            }

            uint8_t tmp[kIoChunk];
            int n = ::recv(sock_, reinterpret_cast<char*>(tmp), int(sizeof(tmp)), 0);

            if(n == 0) {
                return false;
            }

            if(n < 0) {
                if(WSAGetLastError() == WSAETIMEDOUT) timed_out_ = true;
                return false;
            }

            enc_leftover_.insert(enc_leftover_.end(), tmp, tmp + n);
        }
    }

    bool renegotiate() {
        std::wstring target = widen(host_);
        const DWORD req = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT |
                          ISC_REQ_CONFIDENTIALITY | ISC_REQ_ALLOCATE_MEMORY |
                          ISC_REQ_STREAM;

        for(;;) {
            SecBuffer inb[2]{};
            inb[0].BufferType = SECBUFFER_TOKEN;
            inb[0].pvBuffer   = enc_leftover_.data();
            inb[0].cbBuffer   = ULONG(enc_leftover_.size());
            inb[1].BufferType = SECBUFFER_EMPTY;
            SecBufferDesc ind{ SECBUFFER_VERSION, 2, inb };

            SecBuffer outb{};
            outb.BufferType = SECBUFFER_TOKEN;
            SecBufferDesc outd{ SECBUFFER_VERSION, 1, &outb };

            DWORD out_flags = 0;
            TimeStamp ts{};
            SECURITY_STATUS ss = InitializeSecurityContextW(
                &cred_, &ctx_, const_cast<SEC_WCHAR*>(target.c_str()), req, 0,
                SECURITY_NATIVE_DREP, &ind, 0, nullptr, &outd, &out_flags, &ts);

            if(outb.cbBuffer && outb.pvBuffer) {
                bool sent = send_all_raw(sock_, static_cast<uint8_t*>(outb.pvBuffer), outb.cbBuffer);
                FreeContextBuffer(outb.pvBuffer);

                if(!sent) return false;
            }

            if(inb[1].BufferType == SECBUFFER_EXTRA && inb[1].cbBuffer) {
                std::vector<uint8_t> extra(
                    enc_leftover_.end() - inb[1].cbBuffer, enc_leftover_.end());
                enc_leftover_.swap(extra);
            } else {
                enc_leftover_.clear();
            }

            if(ss == SEC_E_OK) {
                return true;
            }

            if(ss == SEC_I_CONTINUE_NEEDED || ss == SEC_E_INCOMPLETE_MESSAGE) {
                uint8_t tmp[kIoChunk];
                int n = ::recv(sock_, reinterpret_cast<char*>(tmp), int(sizeof(tmp)), 0);
                if(n <= 0) return false;

                enc_leftover_.insert(enc_leftover_.end(), tmp, tmp + n);
                continue;
            }

            return false;
        }
    }

    bool                   verify_peer_ = true;
    bool                   wsa_ok_ = false;
    bool                   have_cred_ = false;
    bool                   have_ctx_ = false;
    SOCKET                 sock_ = INVALID_SOCKET;
    std::string            host_;
    CredHandle             cred_{};
    CtxtHandle             ctx_{};
    SecPkgContext_StreamSizes sizes_{};
    std::vector<uint8_t>   enc_leftover_;
    std::vector<uint8_t>   plaintext_;
    std::mutex             sspi_mu_;
    mutable bool           timed_out_ = false;
};

} // namespace

std::unique_ptr<ITransport> make_tls_transport(bool verify_peer) {
    return std::make_unique<SchannelTransport>(verify_peer);
}

} // namespace backend_tunnel
