// Contract cases of the registry state: what a grant, a decision and a fence permit.
#include <string>
#include <vector>

#include "contract_fabric.hpp"

using namespace sbf;
using namespace sbf::test;

namespace {

// domain-a over p1,p2 and domain-b over p2,p3: they overlap at p2.
struct Board {
  RegistryState state;
  RegistryConfig config = registry_config();
  std::vector<JournalRecord> records;
  std::uint64_t step = 10;

  explicit Board(const std::string& name) {
    BootRecord boot;
    boot.node = config.node;
    FabricStore effects;
    StoreRecoveryReport report;
    CHECK_OK(FabricStore::open(fresh_directory(name), config.store_id, StoreOpenOptions{}, effects, report));
    state.set_fabric(std::move(effects));
    CHECK_OK(state.initialise(config, StepClock{}, boot));
    CHECK_OK(state.recover_after_restart(records, now()));
    define("domain-a", "p1,p2");
    define("domain-b", "p2,p3");
  }

  Step now() { return Step{++step}; }

  Status define(std::string_view domain, const Scope& scope) {
    DomainDefinition definition;
    definition.domain = DomainId::make(domain);
    definition.node = NodeId::make("coordinator");
    definition.policy = config.policy.policy;
    definition.scope = scope;
    return state.define_domain(definition, records, now());
  }
  void define(std::string_view domain, std::string_view csv) {
    CHECK_OK(define(domain, Scope::try_parse(csv).value()));
  }

  IncarnationId session() {
    IncarnationId out;
    CHECK_OK(state.allocate_incarnation(records, now(), out));
    return out;
  }

  AllocateEpochResponse allocate(std::string_view domain, IncarnationId incarnation, std::uint64_t attempt) {
    AllocateEpochRequest request;
    request.domain = DomainId::make(domain);
    request.scope = state.domains().at(request.domain).scope;
    request.incarnation = incarnation;
    request.boot = state.boot().boot;
    request.attempt_sequence = Sequence{attempt};
    AllocateEpochResponse response;
    (void)state.allocate_epoch(request, response, records, now());
    return response;
  }

  DecideResponse decide(std::string_view domain, IncarnationId incarnation,
                        const AllocateEpochResponse& held, Step until = Step{100000}) {
    DecideRequest request;
    request.domain = DomainId::make(domain);
    request.scope = state.domains().at(request.domain).scope;
    request.epoch = held.epoch;
    request.incarnation = incarnation;
    request.boot = state.boot().boot;
    request.presented_fence_token = held.fence_token;
    request.mode = AuthorityMode::ExclusiveMutation;
    request.attempt_sequence = Sequence{1};
    const Step at = now();
    std::vector<WitnessAttestation> votes;
    for (std::size_t i = 0; i < 2; ++i) {
      votes.push_back(attestation_of(state.policy().quorum, i, request.domain, request.scope,
                                     held.epoch, incarnation, held.fence_token, Sequence{i + 1}, at, until));
      votes.back().policy_generation = state.policy().generation;
    }
    request.evidence = bundle_with(state.policy().quorum, request.scope, at, votes);
    request.evidence.policy_generation = state.policy().generation;
    DecideResponse response;
    (void)state.decide(request, response, at);
    return response;
  }

  Status commit(std::string_view domain, IncarnationId incarnation, const AllocateEpochResponse& held) {
    CommitRequest request;
    request.domain = DomainId::make(domain);
    request.scope = state.domains().at(request.domain).scope;
    request.epoch = held.epoch;
    request.incarnation = incarnation;
    request.grant = held.grant;
    request.fence_token = held.fence_token;
    request.attempt_sequence = Sequence{1};
    request.operation = "switch-port";
    CommitResponse response;
    return state.commit(request, response, records, now());
  }

  Status fence(std::string_view domain, Epoch epoch, IncarnationId incarnation) {
    FenceRequest request;
    request.domain = DomainId::make(domain);
    request.scope = state.domains().at(request.domain).scope;
    request.epoch = epoch;
    request.incarnation = incarnation;
    FenceResponse response;
    return state.fence(request, response, records, now());
  }
};

}  // namespace

SBF_TEST(contract_registry, an_open_grant_alone_commits_nothing) {
  Board board("no-decision");
  const IncarnationId a = board.session();
  const AllocateEpochResponse held = board.allocate("domain-a", a, 1);
  CHECK_OK(held.status);
  CHECK(!board.commit("domain-a", a, held).is_ok());
  CHECK(board.state.fabric().records().empty());
  CHECK(board.decide("domain-a", a, held).decision.is_authoritative());
  CHECK_OK(board.commit("domain-a", a, held));
}

SBF_TEST(contract_registry, a_refused_decision_takes_the_permission_back) {
  Board board("refused-decision");
  const IncarnationId a = board.session();
  const AllocateEpochResponse held = board.allocate("domain-a", a, 1);
  CHECK(board.decide("domain-a", a, held).decision.is_authoritative());
  CHECK(!board.decide("domain-a", a, held, Step{1}).decision.is_authoritative());
  CHECK(!board.commit("domain-a", a, held).is_ok());
}

SBF_TEST(contract_registry, a_decision_never_outlives_its_evidence) {
  Board board("window");
  const IncarnationId a = board.session();
  const AllocateEpochResponse held = board.allocate("domain-a", a, 1);
  const Step until{board.step + 5};
  const DecideResponse decided = board.decide("domain-a", a, held, until);
  CHECK(decided.decision.is_authoritative());
  CHECK_EQ(decided.decision.valid_until.value(), until.value());
  CHECK_OK(board.commit("domain-a", a, held));
  board.step = until.value();
  CHECK(!board.commit("domain-a", a, held).is_ok());
}

SBF_TEST(contract_registry, a_fence_ends_every_holder_of_its_extents) {
  Board board("overlap");
  const IncarnationId b = board.session();
  const AllocateEpochResponse held = board.allocate("domain-b", b, 1);
  CHECK(board.decide("domain-b", b, held).decision.is_authoritative());
  CHECK_OK(board.fence("domain-a", Epoch{}, IncarnationId{}));
  CHECK(!board.commit("domain-b", b, held).is_ok());
  CHECK(board.state.lineage().open_grants().empty());
  CHECK(board.state.fences().incarnation_fenced(b));
}

SBF_TEST(contract_registry, a_late_fence_does_not_end_the_successor) {
  Board board("late-fence");
  const IncarnationId first = board.session();
  const AllocateEpochResponse old = board.allocate("domain-a", first, 1);
  const IncarnationId second = board.session();
  const AllocateEpochResponse held = board.allocate("domain-a", second, 1);
  CHECK(board.decide("domain-a", second, held).decision.is_authoritative());
  CHECK_OUTCOME(board.fence("domain-a", old.epoch, first), Outcome::Stale);
  CHECK(board.decide("domain-a", second, held).decision.is_authoritative());
  CHECK_OK(board.commit("domain-a", second, held));
}

SBF_TEST(contract_registry, an_incarnation_that_was_never_issued_is_not_fenced) {
  Board board("not-issued");
  const IncarnationId last = board.session();
  CHECK(!board.fence("domain-a", Epoch{}, IncarnationId{last.value() + 1}).is_ok());
  const IncarnationId next = board.session();
  CHECK_OK(board.allocate("domain-a", next, 1).status);
}

SBF_TEST(contract_registry, a_late_duplicate_of_an_attempt_opens_no_epoch) {
  Board board("late-attempt");
  const IncarnationId a = board.session();
  CHECK_OK(board.allocate("domain-a", a, 1).status);
  const AllocateEpochResponse second = board.allocate("domain-a", a, 2);
  CHECK_OK(second.status);
  CHECK(!board.allocate("domain-a", a, 1).status.is_ok());
  const EpochGrant* held = board.state.lineage().find(second.grant);
  CHECK(held != nullptr && held->state == GrantState::Open);
  // The same attempt again is answered with the same grant.
  CHECK_EQ(board.allocate("domain-a", a, 2).grant.value(), second.grant.value());
}

SBF_TEST(contract_registry, a_domain_the_fence_table_cannot_hold_is_not_defined) {
  Board board("too-many");
  std::uint64_t defined = 0;
  for (int i = 0; i < 17; ++i) {
    std::vector<ExtentId> extents;
    for (int k = 0; k < 256; ++k) {
      extents.push_back(ExtentId::make("x" + std::to_string(i) + "-" + std::to_string(k)));
    }
    Scope scope;
    CHECK_OK(Scope::make(extents, scope));
    const std::string name = "wide-" + std::to_string(i);
    if (!board.define(name, scope).is_ok()) continue;
    ++defined;
    const IncarnationId a = board.session();
    CHECK_OK(board.allocate(name, a, 1).status);
  }
  CHECK_EQ(defined, std::uint64_t{15});
  // Nothing refused has used up a record number.
  for (std::size_t i = 1; i < board.records.size(); ++i) {
    if (board.records[i].sequence.value() != board.records[i - 1].sequence.value() + 1) CHECK(false);
  }
}

SBF_TEST(contract_registry, a_record_is_applied_once_and_in_order) {
  Board board("once");
  RegistryState replayed;
  BootRecord boot;
  boot.node = board.config.node;
  CHECK_OK(replayed.initialise(board.config, StepClock{}, boot));
  for (const auto& record : board.records) CHECK_OK(replayed.apply(record));
  CHECK_EQ(replayed.registry_sequence().value(), board.state.registry_sequence().value());
  CHECK_EQ(replayed.generation().value(), board.state.generation().value());
  CHECK(!replayed.apply(board.records.front()).is_ok());
  CHECK_EQ(replayed.registry_sequence().value(), board.state.registry_sequence().value());
}

SBF_TEST(contract_registry, authority_is_possible_under_a_later_policy) {
  Board board("policy");
  CHECK_OK(board.state.define_policy(board.config.policy, board.records, board.now()));
  CHECK_EQ(board.state.policy().generation.value(), std::uint64_t{2});
  const IncarnationId a = board.session();
  const AllocateEpochResponse held = board.allocate("domain-a", a, 1);
  CHECK(board.decide("domain-a", a, held).decision.is_authoritative());
  // And what was decided under it ends with the next one.
  CHECK_OK(board.state.define_policy(board.config.policy, board.records, board.now()));
  CHECK(!board.commit("domain-a", a, held).is_ok());
}
SBF_TEST_MAIN
