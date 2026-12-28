// Contract cases of the durable log and the effect log.
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "fixtures.hpp"
#include "sbf/fabric_store.hpp"
#include "sbf/persistence.hpp"
#include "test_harness.hpp"

#ifdef _WIN32
#include <windows.h>
#endif

using namespace sbf;
using namespace sbf::test;

namespace {

std::filesystem::path fresh(const std::filesystem::path& name) {
  const auto path = temp_root() / name;
  std::error_code ec;
  std::filesystem::remove_all(path, ec);
  std::filesystem::create_directories(path, ec);
  return path;
}

const StoreId kStore = StoreId::make("contract-store");

JournalRecord record_of(std::uint64_t sequence, std::size_t size = 0) {
  JournalRecord record;
  record.kind = RecordKind::StepAdvance;
  record.sequence = Sequence{sequence};
  record.step = Step{sequence};
  record.payload = "payload-" + std::to_string(sequence) + std::string(size, 'x');
  return record;
}

Status open_store(const std::filesystem::path& directory, Store& store, StoreRecoveryReport& report) {
  return Store::open(directory, kStore, StoreOpenOptions{}, store, report);
}

Status open_effects(const std::filesystem::path& directory, FabricStore& store) {
  StoreRecoveryReport report;
  return FabricStore::open(directory, kStore, StoreOpenOptions{}, store, report);
}

Status admit(FabricStore& store, std::uint64_t token, std::size_t extents = 1) {
  std::vector<ExtentId> names;
  for (std::size_t i = 0; i < extents; ++i) {
    names.push_back(ExtentId::make("p" + std::to_string(i) + std::string(extents > 1 ? 58 : 0, 'x')));
  }
  Scope scope;
  CHECK_OK(Scope::make(names, scope));
  MutationRecord record;
  return store.admit(DomainId::make("d"), FenceToken{token}, scope, Epoch{1},
                     IncarnationId{2}, GrantId{1}, "switch-port", Digest256{}, Step{token}, record);
}

std::string bytes_of(const std::filesystem::path& path) {
  std::ifstream file(path, std::ios::binary);
  return std::string(std::istreambuf_iterator<char>(file), {});
}

// Makes the length field of the record at `offset` larger than the rest of the file.
void damage_length(const std::filesystem::path& path, std::size_t offset) {
  std::fstream file(path, std::ios::binary | std::ios::in | std::ios::out);
  file.seekp(static_cast<std::streamoff>(offset) + 1);
  file.put('\x40');  // plus 16384
}

#ifdef _WIN32
// While it lives, only one buffer behind the present end of the file can be written: the
// first part of a larger record gets into the file and the rest does not.
struct EndLocked {
  HANDLE handle;
  OVERLAPPED at{};
  explicit EndLocked(const std::filesystem::path& path) {
    handle = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                         OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    CHECK(handle != INVALID_HANDLE_VALUE);
    at.Offset = static_cast<DWORD>(std::filesystem::file_size(path)) + 4096;
    CHECK(LockFileEx(handle, LOCKFILE_EXCLUSIVE_LOCK, 0, 1 << 20, 0, &at) != 0);
  }
  ~EndLocked() {
    UnlockFileEx(handle, 0, 1 << 20, 0, &at);
    CloseHandle(handle);
  }
};
#endif

}  // namespace

SBF_TEST(contract_store, a_damaged_length_is_not_taken_for_a_torn_tail) {
  const auto directory = fresh("damaged-length");
  std::size_t second = 0;
  {
    Store store;
    StoreRecoveryReport report;
    CHECK_OK(open_store(directory, store, report));
    CHECK_OK(store.append(record_of(1)));
    second = static_cast<std::size_t>(std::filesystem::file_size(directory / "sbf.journal"));
    for (std::uint64_t i = 2; i < 6; ++i) CHECK_OK(store.append(record_of(i)));
  }
  damage_length(directory / "sbf.journal", second);
  const std::string before = bytes_of(directory / "sbf.journal");
  Store store;
  StoreRecoveryReport report;
  CHECK_OUTCOME(open_store(directory, store, report), Outcome::Corrupt);
  CHECK(bytes_of(directory / "sbf.journal") == before);
}

SBF_TEST(contract_store, a_damaged_length_drops_no_effect) {
  const auto directory = fresh("damaged-effect");
  std::size_t second = 0;
  {
    FabricStore store;
    CHECK_OK(open_effects(directory, store));
    CHECK_OK(admit(store, 1));
    second = static_cast<std::size_t>(std::filesystem::file_size(directory / "sbf.fabric"));
    for (std::uint64_t i = 2; i < 6; ++i) CHECK_OK(admit(store, i));
  }
  damage_length(directory / "sbf.fabric", second);
  FabricStore store;
  CHECK_OUTCOME(open_effects(directory, store), Outcome::Corrupt);
}

SBF_TEST(contract_store, a_genuine_torn_tail_is_still_recovered) {
  const auto directory = fresh("torn");
  {
    Store store;
    StoreRecoveryReport report;
    CHECK_OK(open_store(directory, store, report));
    for (std::uint64_t i = 1; i < 4; ++i) CHECK_OK(store.append(record_of(i)));
  }
  const auto journal = directory / "sbf.journal";
  const auto whole = std::filesystem::file_size(journal);
  const std::string bytes = bytes_of(journal);
  const auto record = whole / 3;
  for (std::uintmax_t cut = whole - record + 1; cut < whole; ++cut) {
    std::ofstream(journal, std::ios::binary | std::ios::trunc) << bytes.substr(0, static_cast<std::size_t>(cut));
    Store store;
    StoreRecoveryReport report;
    CHECK_OK(open_store(directory, store, report));
    CHECK_EQ(store.last_sequence().value(), std::uint64_t{2});
    CHECK(report.torn_tail_recovered);
  }
}

SBF_TEST(contract_store, records_without_their_header_belong_to_no_store) {
  const auto directory = fresh("headless");
  {
    Store store;
    StoreRecoveryReport report;
    CHECK_OK(open_store(directory, store, report));
    CHECK_OK(store.append(record_of(1)));
    FabricStore effects;
    CHECK_OK(open_effects(directory, effects));
    CHECK_OK(admit(effects, 1));
  }
  std::filesystem::remove(directory / "sbf.store");
  std::filesystem::remove(directory / "sbf.fabric.store");
  Store store;
  StoreRecoveryReport report;
  CHECK(!open_store(directory, store, report).is_ok());
  FabricStore effects;
  CHECK(!open_effects(directory, effects).is_ok());
}

SBF_TEST(contract_store, a_directory_may_have_any_letters) {
  const auto directory = fresh(std::filesystem::path(u8"\u0416\u0443\u0440\u043d\u0430\u043b-\u6f22\u5b57"));
  for (std::uint64_t i = 1; i < 3; ++i) {
    Store store;
    StoreRecoveryReport report;
    CHECK_OK(open_store(directory, store, report));
    CHECK_EQ(store.last_sequence().value(), i - 1);
    CHECK_OK(store.append(record_of(i)));
    FabricStore effects;
    CHECK_OK(open_effects(directory, effects));
    CHECK_OK(admit(effects, i));
  }
}

#ifdef _WIN32
SBF_TEST(contract_store, a_failed_append_leaves_nothing_of_itself) {
  const auto directory = fresh("failed-append");
  {
    Store store;
    StoreRecoveryReport report;
    CHECK_OK(open_store(directory, store, report));
    CHECK_OK(store.append(record_of(1)));
    {
      const EndLocked locked(directory / "sbf.journal");
      CHECK(!store.append(record_of(2, 20000)).is_ok());
    }
    CHECK_OK(store.append(record_of(2)));
    CHECK_OK(store.append(record_of(3)));
  }
  Store store;
  StoreRecoveryReport report;
  CHECK_OK(open_store(directory, store, report));
  CHECK_EQ(store.last_sequence().value(), std::uint64_t{3});
  CHECK(!report.torn_tail_recovered);
}

SBF_TEST(contract_store, a_failed_effect_leaves_nothing_of_itself) {
  const auto directory = fresh("failed-effect");
  {
    FabricStore store;
    CHECK_OK(open_effects(directory, store));
    CHECK_OK(admit(store, 1));
    {
      const EndLocked locked(directory / "sbf.fabric");
      CHECK(!admit(store, 2, 200).is_ok());
    }
    CHECK_OK(admit(store, 3));
    CHECK_EQ(store.records().size(), std::size_t{2});
  }
  FabricStore store;
  CHECK_OK(open_effects(directory, store));
  CHECK_EQ(store.records().size(), std::size_t{2});
}

SBF_TEST(contract_store, a_reader_of_the_journal_does_not_end_the_store) {
  const auto directory = fresh("reader");
  Store store;
  StoreRecoveryReport report;
  CHECK_OK(open_store(directory, store, report));
  CHECK_OK(store.append(record_of(1)));
  {
    std::ifstream reader(directory / "sbf.journal", std::ios::binary);
    (void)store.checkpoint("state", Sequence{1}, Step{1});
    CHECK_OK(store.append(record_of(2)));
  }
  store = Store{};
  StoreRecoveryReport again;
  CHECK_OK(open_store(directory, store, again));
  CHECK(again.snapshot_loaded);
  CHECK_EQ(store.last_sequence().value(), std::uint64_t{2});
}

SBF_TEST(contract_store, a_snapshot_that_cannot_be_read_is_not_missing) {
  const auto directory = fresh("held-snapshot");
  Store store;
  StoreRecoveryReport report;
  CHECK_OK(open_store(directory, store, report));
  CHECK_OK(store.append(record_of(1)));
  CHECK_OK(store.checkpoint("state", Sequence{1}, Step{1}));
  const HANDLE held = CreateFileW((directory / "sbf.snapshot").c_str(), GENERIC_READ, 0, nullptr,
                                  OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  CHECK(held != INVALID_HANDLE_VALUE);
  std::string blob;
  SnapshotHeader header;
  CHECK_OUTCOME(store.load_snapshot(blob, header), Outcome::Unreachable);
  CloseHandle(held);
  CHECK_OK(store.load_snapshot(blob, header));
}
#endif
SBF_TEST_MAIN
