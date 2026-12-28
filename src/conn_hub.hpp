#pragma once

// Internal: shared connection registry used by the registry and witness
// services.
//
// Threading contract (documented in docs/OWNERSHIP_AUDIT.md):
//   * one thread per accepted connection, owning its socket and frame decoder;
//   * service state is guarded by a single mutex held only for the duration of a
//     state transition - never across a socket write and never across a
//     callback;
//   * shutdown sets a flag, shuts every live socket down (which unblocks the
//     blocked recv in the peer thread), then waits for the active count to reach
//     zero on a condition variable. No sleeps, no polling, no timeouts.

#include <condition_variable>
#include <cstddef>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "sbf/limits.hpp"
#include "sbf/net.hpp"

namespace sbf::internal {

struct LiveConnection {
  std::shared_ptr<net::Socket> socket;
};

class ConnectionHub {
 public:
  // Registers a connection. The registration and the stopping check happen under
  // the same lock, so a connection can never slip in after begin_stop() has taken
  // its snapshot: it is either in the snapshot or it observes stopping_ and is
  // shut down immediately. Without this the peer thread would park forever in a
  // blocking read on a socket nobody will ever close.
  // False when the service stops or has as many connections as it can serve. The connection
  // is then not taken over.
  bool add(const std::shared_ptr<net::Socket>& socket) {
    std::lock_guard<std::mutex> guard(mutex_);
    if (stopping_ || active_ >= limits::kMaxSessions + limits::kListenBacklog) return false;
    ++active_;
    live_.push_back(LiveConnection{socket});
    return true;
  }

  void remove(const std::shared_ptr<net::Socket>& socket) {
    std::lock_guard<std::mutex> guard(mutex_);
    for (auto it = live_.begin(); it != live_.end(); ++it) {
      if (it->socket.get() == socket.get()) {
        live_.erase(it);
        break;
      }
    }
    if (active_ > 0) --active_;
    if (active_ == 0) drained_.notify_all();
  }

  bool stopping() const {
    std::lock_guard<std::mutex> guard(mutex_);
    return stopping_;
  }

  // Marks the hub as stopping and shuts every live socket down so that blocked
  // reads return immediately.
  void begin_stop() {
    // Under the lock: a connection that ends at the same time closes its handle under it as
    // well, so no handle is shut down that already belongs to somebody else.
    std::lock_guard<std::mutex> guard(mutex_);
    if (stopping_) return;
    stopping_ = true;
    for (auto& entry : live_) {
      if (entry.socket) entry.socket->shutdown();
    }
  }

  // Ends one connection. After a refusal the peer first gets the time to read it: closing
  // with unread bytes resets the connection and takes the answer with it.
  void end(const std::shared_ptr<net::Socket>& socket, bool refused) {
    if (refused && !stopping()) {
      socket->finish_sending();
      std::string rest;
      for (int waited = 0; waited < 20 && !stopping(); ++waited) {
        bool readable = false;
        if (!socket->wait_readable(10, readable).is_ok()) break;
        std::size_t read = 0;
        if (readable && (!socket->read_some(rest, 65536, read).is_ok() || read == 0)) break;
      }
    }
    std::lock_guard<std::mutex> guard(mutex_);
    socket->shutdown();
    socket->close();
  }

  void wait_drained() {
    std::unique_lock<std::mutex> lock(mutex_);
    while (active_ != 0) {
      drained_.wait(lock);
    }
    live_.clear();
  }

  std::size_t active() const {
    std::lock_guard<std::mutex> guard(mutex_);
    return active_;
  }

 private:
  mutable std::mutex mutex_;
  std::condition_variable drained_;
  std::vector<LiveConnection> live_;
  std::size_t active_ = 0;
  bool stopping_ = false;
};

}  // namespace sbf::internal
