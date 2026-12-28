// Contract cases of the registry service, the witness service and their connections.
#include <chrono>
#include <filesystem>
#include <string>
#include <thread>
#include <vector>

#include "contract_fabric.hpp"
#include "sbf/net.hpp"
#include "sbf/protocol.hpp"

#ifdef _WIN32
#include <windows.h>
#endif

using namespace sbf;
using namespace sbf::test;

namespace {

Status open_registry(RegistryService& service, const RegistryConfig& config,
                     const std::filesystem::path& root) {
  StoreRecoveryReport report;
  return service.open(config, root, report);
}

// Sends the bytes on a connection of its own and returns the first frame that comes back.
Status first_answer(const net::Endpoint& endpoint, const std::string& bytes, Frame& out,
                    int wait_ms = 0) {
  net::Socket socket;
  if (auto st = net::connect(endpoint, socket); !st.is_ok()) return st;
  if (auto st = socket.write_all(bytes); !st.is_ok()) return st;
  std::this_thread::sleep_for(std::chrono::milliseconds(wait_ms));
  FrameDecoder decoder;
  std::vector<Frame> frames;
  for (;;) {
    std::string chunk;
    std::size_t read = 0;
    if (auto st = socket.read_some(chunk, 65536, read); !st.is_ok()) return st;
    if (read == 0) return Status::make(Outcome::Closed, Reason::ConnectionClosed);
    if (auto st = decoder.push(chunk, frames); !st.is_ok()) return st;
    if (!frames.empty()) {
      out = frames.front();
      return Status::ok();
    }
  }
}

std::string request_frame(MessageType type, std::uint64_t id, std::string payload = {}) {
  Frame frame;
  frame.header.type = type;
  frame.header.request_id = RequestId{id};
  frame.payload = std::move(payload);
  return encode_frame(frame);
}

}  // namespace

SBF_TEST(contract_service, one_directory_has_one_registry) {
  const auto root = fresh_directory("two-registries");
  RegistryService first;
  CHECK_OK(open_registry(first, registry_config(), root));
  CHECK_OK(first.bind(net::Endpoint{"127.0.0.1", 0}));
  first.start();
  {
    RegistryService second;
    CHECK_OUTCOME(open_registry(second, registry_config(), root), Outcome::Conflict);
  }
  first.stop();
  first.join();
  RegistryService successor;
  CHECK_OK(open_registry(successor, registry_config(), root));
}

SBF_TEST(contract_service, the_configured_policy_is_in_force_after_every_start) {
  for (const std::uint64_t every : {std::uint64_t{1}, std::uint64_t{512}}) {
    const auto root = fresh_directory("policy-" + std::to_string(every));
    RegistryConfig config = registry_config(1);
    config.checkpoint_every_records = every;
    for (int start = 0; start < 2; ++start) {
      RegistryService service;
      CHECK_OK(open_registry(service, config, root));
      CHECK_EQ(service.state().policy().generation.value(), std::uint64_t{1});
    }
    config.policy = policy_of(2, QuorumMode::ThresholdDistinctWitnesses, 2);
    for (int start = 0; start < 2; ++start) {
      RegistryService service;
      CHECK_OK(open_registry(service, config, root));
      CHECK_EQ(service.state().policy().quorum.threshold, std::uint32_t{2});
      // What was attested under the old policy counts for nothing under the new one.
      CHECK_EQ(service.state().policy().generation.value(), std::uint64_t{2});
    }
  }
}

SBF_TEST(contract_service, nobody_commits_for_another_session) {
  Fabric fabric("other-session");
  fabric.start();
  fabric.define("domain-a", "p1");
  Coordinator holder(fabric.coordinator("domain-a", "p1"));
  CHECK_OK(holder.connect(hello_of(ClientKind::Coordinator)));
  CoordinatorReport report;
  CHECK_OK(holder.mutate("switch-port", 1, report));
  CHECK_EQ(report.applied, std::uint64_t{1});

  RegistryClient other;
  CHECK_OK(other.connect(fabric.registry->endpoint(), hello_of(ClientKind::Coordinator)));
  CommitRequest request;
  request.domain = DomainId::make("domain-a");
  request.scope = Scope::try_parse("p1").value();
  request.epoch = holder.epoch();
  request.incarnation = holder.incarnation();
  request.grant = holder.grant();
  request.fence_token = holder.token();
  request.attempt_sequence = Sequence{9};
  request.operation = "switch-port";
  CommitResponse response;
  const Status sent = other.commit(request, response);
  CHECK(!sent.is_ok() || !response.status.is_ok());
  CHECK_OK(holder.mutate("switch-port", 1, report));
  CHECK_EQ(report.attempts.back().store_sequence.value(), std::uint64_t{2});
}

SBF_TEST(contract_service, a_coordinator_releases_only_its_own_grant) {
  Fabric fabric("foreign-release");
  fabric.start();
  fabric.define("domain-a", "p1");
  Coordinator holder(fabric.coordinator("domain-a", "p1"));
  CHECK_OK(holder.connect(hello_of(ClientKind::Coordinator)));
  CoordinatorReport report;
  CHECK_OK(holder.mutate("switch-port", 1, report));
  RegistryClient other;
  CHECK_OK(other.connect(fabric.registry->endpoint(), hello_of(ClientKind::Coordinator)));
  ReleaseRequest request;
  request.grant = holder.grant();
  ReleaseResponse response;
  const Status sent = other.release(request, response);
  CHECK(!sent.is_ok() || !response.status.is_ok());
  CHECK_OK(holder.mutate("switch-port", 1, report));
  CHECK_EQ(report.applied, std::uint64_t{1});
}

SBF_TEST(contract_service, an_observer_changes_nothing) {
  Fabric fabric("observer");
  fabric.start();
  fabric.define("domain-a", "p1");
  Coordinator holder(fabric.coordinator("domain-a", "p1"));
  CHECK_OK(holder.connect(hello_of(ClientKind::Coordinator)));
  CoordinatorReport report;
  CHECK_OK(holder.mutate("switch-port", 1, report));
  RegistryClient observer;
  CHECK_OK(observer.connect(fabric.registry->endpoint(), hello_of(ClientKind::Observer)));
  FenceRequest fence;
  fence.domain = DomainId::make("domain-a");
  fence.scope = Scope::try_parse("p1").value();
  FenceResponse fenced;
  CHECK(!observer.fence(fence, fenced).is_ok());
  ReleaseRequest release;
  release.grant = holder.grant();
  ReleaseResponse released;
  CHECK(!observer.release(release, released).is_ok());
  DomainDefinition definition;
  definition.domain = DomainId::make("domain-x");
  definition.node = NodeId::make("client");
  definition.policy = fabric.config.policy.policy;
  definition.scope = Scope::try_parse("p7").value();
  DefineDomainResponse defined;
  CHECK(!observer.define_domain(definition, defined).is_ok());
  CHECK_OK(holder.mutate("switch-port", 1, report));
  CHECK_EQ(report.applied, std::uint64_t{1});
}

SBF_TEST(contract_service, a_witness_serves_any_number_of_sessions_in_turn) {
  Fabric fabric("many-sessions");
  fabric.start();
  std::uint64_t refused = 0;
  for (std::size_t i = 0; i < limits::kMaxSessions + 20; ++i) {
    WitnessClient client(WitnessId::make("witness-0"), FaultDomainId::make("fd-0"),
                         fabric.witnesses.front()->endpoint());
    if (!client.connect(hello_of(ClientKind::Coordinator)).is_ok()) ++refused;
    // The session ends when the witness has seen the end of the connection.
    client.close();
    if (i % 50 == 49) std::this_thread::sleep_for(std::chrono::milliseconds(200));
  }
  CHECK_EQ(refused, std::uint64_t{0});
}

SBF_TEST(contract_service, a_witness_says_why_it_refuses_a_peer_without_a_hello) {
  Fabric fabric("no-hello");
  fabric.start();
  Frame answer;
  CHECK_OK(first_answer(fabric.witnesses.front()->endpoint(),
                        request_frame(MessageType::AttestRequest, 1, encode(AttestRequest{})), answer));
  ErrorResponse error;
  CHECK(answer.header.type == MessageType::ErrorResponse);
  CHECK_OK(decode(answer.payload, error));
  CHECK(error.status.reason == Reason::SessionMismatch);
}

SBF_TEST(contract_service, a_refusal_reaches_a_peer_that_has_sent_more) {
  Fabric fabric("refusal");
  fabric.start();
  std::string bytes = request_frame(MessageType::InspectRequest, 1);
  for (int i = 0; i < 4; ++i) {
    bytes += request_frame(MessageType::InspectRequest, 2, std::string(200000, 'x'));
  }
  Frame answer;
  // Whatever the end of the connection sends, a reset included, is here before the read.
  CHECK_OK(first_answer(fabric.registry->endpoint(), bytes, answer, 400));
  CHECK(answer.header.type == MessageType::ErrorResponse);
}

SBF_TEST(contract_service, a_frame_with_a_flag_nobody_defined_is_refused) {
  Frame frame;
  frame.header.type = MessageType::PingRequest;
  frame.header.flags = 1;
  FrameDecoder decoder;
  std::vector<Frame> frames;
  CHECK(!decoder.push(encode_frame(frame), frames).is_ok());
  CHECK(frames.empty());
}

SBF_TEST(contract_service, a_witness_attests_no_window_that_ends_before_it_begins) {
  WitnessService witness;
  WitnessConfig config;
  config.witness = WitnessId::make("witness-0");
  config.fault_domain = FaultDomainId::make("fd-0");
  CHECK_OK(witness.configure(config));
  AttestRequest request;
  request.subject_domain = DomainId::make("domain-a");
  request.subject_scope = Scope::try_parse("p1").value();
  request.epoch = Epoch{1};
  request.incarnation = IncarnationId{2};
  request.fence_token = FenceToken{1};
  request.policy_generation = Generation{1};
  request.requester_step = Step{Step::max_value() - 5};
  AttestResponse response;
  CHECK(!witness.attest(request, response, Step{1}).is_ok());
}

#ifdef _WIN32
SBF_TEST(contract_service, after_a_failed_append_nothing_is_decided_or_changed) {
  Fabric fabric("failed-append");
  fabric.start();
  fabric.define("domain-a", "p1");
  Coordinator holder(fabric.coordinator("domain-a", "p1"));
  CHECK_OK(holder.connect(hello_of(ClientKind::Coordinator)));
  CoordinatorReport report;
  CHECK_OK(holder.mutate("switch-port", 1, report));
  const auto journal = fabric.root / "registry" / "sbf.journal";
  const HANDLE handle = CreateFileW(journal.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  OVERLAPPED at{};
  at.Offset = static_cast<DWORD>(std::filesystem::file_size(journal)) + 4;
  CHECK(LockFileEx(handle, LOCKFILE_EXCLUSIVE_LOCK, 0, 1 << 20, 0, &at) != 0);
  CommitRequest request;
  request.domain = DomainId::make("domain-a");
  request.scope = Scope::try_parse("p1").value();
  request.epoch = holder.epoch();
  request.incarnation = holder.incarnation();
  request.grant = holder.grant();
  request.fence_token = holder.token();
  request.attempt_sequence = Sequence{20};
  request.operation = "switch-port";
  CommitResponse response;
  CHECK(!holder.registry().commit(request, response).is_ok());
  UnlockFileEx(handle, 0, 1 << 20, 0, &at);
  CloseHandle(handle);
  const std::size_t effects = fabric.registry->state().fabric().records().size();

  // The state in memory is ahead of the log: nobody is told that it is in force.
  RegistryClient late;
  CHECK(!late.connect(fabric.registry->endpoint(), hello_of(ClientKind::Coordinator)).is_ok());
  CHECK(!holder.registry().commit(request, response).is_ok());
  CHECK(!holder.registry().commit(request, response).is_ok());
  CHECK_EQ(fabric.registry->state().fabric().records().size(), effects);

  fabric.stop_registry();
  CHECK(fabric.start_registry());
  Coordinator successor(fabric.coordinator("domain-a", "p1"));
  CHECK_OK(successor.connect(hello_of(ClientKind::Coordinator)));
  CHECK_OK(successor.mutate("switch-port", 2, report));
  CHECK_EQ(report.applied, std::uint64_t{2});
}

SBF_TEST(contract_service, a_checkpoint_that_fails_does_not_fail_what_is_durable) {
  Fabric fabric("failed-checkpoint");
  fabric.config.checkpoint_every_records = 3;
  fabric.start();
  fabric.define("domain-a", "p1");
  // The place of the snapshot is taken by a directory, so it can never be written.
  std::filesystem::remove(fabric.root / "registry" / "sbf.snapshot");
  std::filesystem::create_directories(fabric.root / "registry" / "sbf.snapshot" / "taken");
  Coordinator holder(fabric.coordinator("domain-a", "p1"));
  CHECK_OK(holder.connect(hello_of(ClientKind::Coordinator)));
  CoordinatorReport report;
  CHECK_OK(holder.mutate("switch-port", 6, report));
  CHECK_EQ(report.applied, std::uint64_t{6});
}
#endif
SBF_TEST_MAIN
