#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <utility>

#ifdef __linux__
#include <cerrno>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif

namespace omega::online::web_uya {

inline constexpr auto auth_socket_path = "auth/accounts.sock";

// One bounded request and reply per local socket. No credentials enter the shared files.
class AuthSocket {
public:
    AuthSocket() = default;
    AuthSocket(const AuthSocket&) = delete;
    AuthSocket& operator=(const AuthSocket&) = delete;
    AuthSocket(AuthSocket&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}
    AuthSocket& operator=(AuthSocket&& other) noexcept {
        if (this != &other) {
            close();
            fd_ = std::exchange(other.fd_, -1);
        }
        return *this;
    }
    ~AuthSocket() { close(); }

    bool submit(const std::string& path, std::string_view request) {
#ifdef __linux__
        sockaddr_un address{};
        if (path.empty() || path.size() >= sizeof(address.sun_path)) return false;
        address.sun_family = AF_UNIX;
        path.copy(address.sun_path, path.size());
        fd_ = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd_ < 0 || ::connect(fd_, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) return false;
        return ::send(fd_, request.data(), request.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(request.size());
#else
        (void)path;
        (void)request;
        return false;
#endif
    }

    std::optional<std::string> receive() const {
#ifdef __linux__
        char reply[80];
        const auto count = ::recv(fd_, reply, sizeof(reply), MSG_TRUNC);
        if (count > 0 && count <= static_cast<ssize_t>(sizeof(reply))) return std::string(reply, count);
        if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return std::nullopt;
#endif
        return std::string{};
    }

private:
    void close() {
#ifdef __linux__
        if (fd_ >= 0) ::close(fd_);
#endif
    }
    int fd_ = -1;
};

}  // namespace omega::online::web_uya
