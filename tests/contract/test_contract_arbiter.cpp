// Contract cases of the decision rules, the evidence, the planner and the scope index.
#include <algorithm>
#include <string>
#include <vector>

#include "fixtures.hpp"
#include "sbf/arbiter.hpp"
#include "sbf/scope.hpp"
#include "test_harness.hpp"

using namespace sbf;
using namespace sbf::test;

namespace {

// Epoch 5 of domain-a over p1,p2,p3 with full evidence.
struct Holder {
  Fixture fixture;
  Holder() {
    fixture.lineage.close_grant(fixture.grant, GrantState::Fenced, Reason::ExtentFenced, Step{2});
    EpochGrant next;
    next.id = GrantId{2};
    next.domain = fixture.domain;
    next.scope = fixture.scope.digest();
    next.extents = fixture.scope;
    next.epoch = Epoch{5};
    next.incarnation = IncarnationId{9};
    next.boot = BootId{9};
    next.fence_token = FenceToken{7};
    next.opened_at = Step{3};
    CHECK_OK(fixture.lineage.open_grant(next));
    CHECK_OK(fixture.fences.adopt(fixture.scope, FenceToken{7}, Epoch{5}, IncarnationId{9},
                                  GrantId{2}, Step{3}));
    fixture.epoch = Epoch{5};
    fixture.incarnation = IncarnationId{9};
    fixture.token = FenceToken{7};
    fixture.grant = GrantId{2};
  }
  AuthorityRequest request() const {
    return request_of(fixture.domain, fixture.scope, fixture.epoch, fixture.incarnation,
                      fixture.token, fixture.full_evidence());
  }
};

CompetingClaim rival(std::string_view csv, Epoch epoch) {
  CompetingClaim claim;
  claim.claim = ClaimId::make("claim-rival");
  claim.domain = DomainId::make("domain-b");
  claim.scope = Scope::try_parse(csv).value_or(Scope{});
  claim.epoch = epoch;
  claim.incarnation = IncarnationId{77};
  claim.fence_token = FenceToken{6};
  claim.grant = GrantId{50};
  claim.evidence_state = EvidenceState::Current;
  claim.active = true;
  return claim;
}

}  // namespace

SBF_TEST(contract_arbiter, an_active_older_holder_is_never_joined_by_a_second_one) {
  Holder holder;
  holder.fixture.policy.fence_lower_epoch_claimants = false;
  ArbiterView view = holder.fixture.view();
  view.competing.push_back(rival("p3,p4", Epoch{2}));
  CHECK(!decide_authority(holder.request(), view).is_authoritative());
}

SBF_TEST(contract_arbiter, one_epoch_never_has_two_holders) {
  Holder holder;
  holder.fixture.policy.equal_epoch_conflict_is_fatal = false;
  ArbiterView view = holder.fixture.view();
  view.competing.push_back(rival("p3,p4", Epoch{5}));
  const AuthorityDecision decision = decide_authority(holder.request(), view);
  CHECK(!decision.is_authoritative());
  CHECK(decision.status.reason == Reason::EqualEpochConflict);
}

SBF_TEST(contract_arbiter, authority_ends_with_the_first_of_its_evidence) {
  Holder holder;
  AuthorityRequest request = holder.request();
  request.evidence.attestations[1].valid_until = Step{40};
  const AuthorityDecision decision = decide_authority(request, holder.fixture.view());
  CHECK(decision.is_authoritative());
  CHECK_EQ(decision.valid_until.value(), std::uint64_t{40});
}

SBF_TEST(contract_arbiter, a_rival_with_the_same_epoch_revokes_a_decision) {
  Holder holder;
  ArbiterView view = holder.fixture.view();
  const AuthorityDecision decision = decide_authority(holder.request(), view);
  CHECK(decision.is_authoritative());
  view.competing.push_back(rival("p3,p4", Epoch{5}));
  CHECK(check_revocation(decision, view).revoked);
}

SBF_TEST(contract_arbiter, a_claim_over_other_extents_revokes_nothing) {
  Holder holder;
  ArbiterView view = holder.fixture.view();
  const AuthorityDecision decision = decide_authority(holder.request(), view);
  CHECK(decision.is_authoritative());
  view.competing.push_back(rival("p8,p9", Epoch{50}));
  CHECK(!check_revocation(decision, view).revoked);
}

SBF_TEST(contract_arbiter, two_statements_under_one_sequence_contradict_in_any_order) {
  Holder holder;
  AuthorityRequest request = holder.request();
  WitnessAttestation denial = request.evidence.attestations.front();
  denial.support = false;
  request.evidence.attestations.push_back(denial);
  for (int order = 0; order < 2; ++order) {
    CHECK(decide_authority(request, holder.fixture.view()).verdict == AuthorityVerdict::Conflict);
    std::reverse(request.evidence.attestations.begin(), request.evidence.attestations.end());
  }
}

SBF_TEST(contract_arbiter, evidence_older_than_the_horizon_of_the_profile_is_stale) {
  Holder holder;
  holder.fixture.policy.quorum.evidence_horizon_steps = 100;
  holder.fixture.now = Step{101};
  CHECK(decide_authority(holder.request(), holder.fixture.view()).is_authoritative());
  holder.fixture.now = Step{102};
  CHECK(!decide_authority(holder.request(), holder.fixture.view()).is_authoritative());
}

SBF_TEST(contract_arbiter, two_candidates_under_one_claim_are_no_input) {
  Holder holder;
  const std::vector<AuthorityRequest> twice{holder.request(), holder.request()};
  const AuthorityPlan plan = select_authority_set(twice, holder.fixture.view(), 0);
  CHECK(plan.outcome == SelectionOutcome::Invalid);
  CHECK(plan.status.reason == Reason::DuplicateEntry);
}

SBF_TEST(contract_arbiter, a_plan_with_an_altered_window_is_not_valid) {
  Holder holder;
  const std::vector<AuthorityRequest> candidates{holder.request()};
  AuthorityPlan plan = select_authority_set(candidates, holder.fixture.view(), 0);
  CHECK_EQ(plan.authorized.size(), std::size_t{1});
  CHECK_OK(validate_plan(plan, candidates, holder.fixture.view()));
  plan.authorized.front().valid_until = Step{plan.authorized.front().valid_until.value() + 500};
  CHECK(!validate_plan(plan, candidates, holder.fixture.view()).is_ok());
}

SBF_TEST(contract_arbiter, a_refused_claim_leaves_no_extent_in_the_index) {
  ScopeIndex index;
  std::size_t next = 0;
  const auto scope_of = [&next](std::size_t count) {
    std::vector<ExtentId> extents;
    for (std::size_t i = 0; i < count; ++i) extents.push_back(ExtentId::make("e" + std::to_string(next++)));
    Scope scope;
    CHECK_OK(Scope::make(extents, scope));
    return scope;
  };
  const Scope first = scope_of(256);
  CHECK_OK(index.add(ClaimId::make("c0"), first));
  for (int i = 1; i < 15; ++i) CHECK_OK(index.add(ClaimId::make("c" + std::to_string(i)), scope_of(256)));
  CHECK_OK(index.add(ClaimId::make("c15"), scope_of(255)));
  const Scope pair = scope_of(2);  // room for one of them only
  CHECK_OUTCOME(index.add(ClaimId::make("late"), pair), Outcome::Exhausted);
  std::vector<ClaimId> found;
  CHECK(index.query(pair, found, limits::kMaxSearchNodes) == SearchResult::Absent);
  // What is indexed already needs no room.
  CHECK_OK(index.add(ClaimId::make("last"), scope_of(1)));
  CHECK_OK(index.add(ClaimId::make("c0"), first));
}
SBF_TEST_MAIN
