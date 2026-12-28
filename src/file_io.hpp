#pragma once

// File primitives shared by the durable log and the effect log. Internal header.

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <string>
#include <string_view>

#include "sbf/status.hpp"

#ifdef _WIN32
#include <io.h>
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#endif

namespace sbf::internal {

inline std::FILE* open_file(const std::filesystem::path& path, const char* mode) noexcept {
#ifdef _WIN32
  wchar_t wide[8] = {};
  for (std::size_t i = 0; i < 7 && mode[i] != '\0'; ++i) wide[i] = static_cast<wchar_t>(mode[i]);
  return ::_wfopen(path.c_str(), wide);
#else
  return std::fopen(path.c_str(), mode);
#endif
}

inline Status flush_to_disk(std::FILE* file) {
  if (std::fflush(file) != 0) {
    return Status::make(Outcome::Unreachable, Reason::EffectNotVerified, 1);
  }
#ifdef _WIN32
  if (_commit(_fileno(file)) != 0) {
    return Status::make(Outcome::Unreachable, Reason::EffectNotVerified, 2);
  }
#else
  if (fsync(fileno(file)) != 0) {
    return Status::make(Outcome::Unreachable, Reason::EffectNotVerified, 3);
  }
#endif
  return Status::ok();
}

// Cuts the file at \p size. Used for a torn tail and for the rest of a failed append.
inline Status cut_file(const std::filesystem::path& path, std::uint64_t size) {
  std::error_code ec;
  std::filesystem::resize_file(path, size, ec);
  if (ec) {
    return Status::make(Outcome::Unreachable, Reason::EffectNotVerified,
                        static_cast<std::uint64_t>(ec.value()));
  }
  return Status::ok();
}

// Appends one framed record behind \p good_end. After a failure the file ends at
// \p good_end again; when that cannot be restored, \p file is closed and stays closed, so
// that no later record can follow half of this one.
inline Status append_whole(const std::filesystem::path& path, void*& file, std::string_view bytes,
                           std::uint64_t& good_end) {
  auto* stream = static_cast<std::FILE*>(file);
  Status written = Status::ok();
  if (std::fwrite(bytes.data(), 1, bytes.size(), stream) != bytes.size()) {
    written = Status::make(Outcome::Unreachable, Reason::EffectNotVerified);
  } else {
    written = flush_to_disk(stream);
  }
  if (written.is_ok()) {
    good_end += bytes.size();
    return written;
  }
  std::fclose(stream);
  file = nullptr;
  if (cut_file(path, good_end).is_ok()) file = open_file(path, "ab");
  return written;
}

// One owner for each store directory. Two registries over one directory would each hand out
// tokens and epochs of their own.
class DirectoryLock {
 public:
  DirectoryLock() = default;
  DirectoryLock(const DirectoryLock&) = delete;
  DirectoryLock& operator=(const DirectoryLock&) = delete;

  ~DirectoryLock() {
#ifdef _WIN32
    if (handle_ != INVALID_HANDLE_VALUE) ::CloseHandle(handle_);
#else
    if (handle_ >= 0) ::close(handle_);
#endif
  }

  static Status take(const std::filesystem::path& path, std::shared_ptr<void>& out) {
    auto lock = std::make_shared<DirectoryLock>();
#ifdef _WIN32
    lock->handle_ = ::CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                                  OPEN_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, nullptr);
    if (lock->handle_ == INVALID_HANDLE_VALUE) {
      const DWORD code = ::GetLastError();
      return code == ERROR_SHARING_VIOLATION || code == ERROR_ACCESS_DENIED
                 ? Status::make(Outcome::Conflict, Reason::StoreBusy, code)
                 : Status::make(Outcome::Unreachable, Reason::StoreNotFound, code);
    }
#else
    lock->handle_ = ::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    if (lock->handle_ < 0) {
      return Status::make(Outcome::Unreachable, Reason::StoreNotFound,
                          static_cast<std::uint64_t>(errno));
    }
    if (::flock(lock->handle_, LOCK_EX | LOCK_NB) != 0) {
      return Status::make(Outcome::Conflict, Reason::StoreBusy, static_cast<std::uint64_t>(errno));
    }
#endif
    out = std::move(lock);
    return Status::ok();
  }

 private:
#ifdef _WIN32
  HANDLE handle_ = INVALID_HANDLE_VALUE;
#else
  int handle_ = -1;
#endif
};

// Whether the file is there. An answer the file system refuses is not an absence.
inline Status file_present(const std::filesystem::path& path, bool& present) {
  std::error_code ec;
  present = std::filesystem::exists(path, ec);
  if (ec) {
    return Status::make(Outcome::Unreachable, Reason::StoreNotFound,
                        static_cast<std::uint64_t>(ec.value()));
  }
  return Status::ok();
}

}  // namespace sbf::internal
