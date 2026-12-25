# Verification evidence by requirement

The denominator is the set of distinct numbered **requirements** in the
specifications. Count a rule once, regardless of how many harnesses exercise
it. Exclude design notes, examples, test plans (P identifiers) and unnumbered
prose. This is a project inventory. It does not measure the fraction of DNS,
the RFCs or the implementation proved correct.

- **Direct** means the named assertions address the whole stated rule at
  the stated interface across its input domain. The boundary still matters.
- **Partial** means a bound, selected fixture, helper decision or unchecked
  connection to the caller leaves part of the rule open.
- **Open** means no linked proof of this rule. Tests may still exercise it.

The grades below are human judgments. The checker validates identifiers,
links and completed runs. It cannot decide whether assertions are adequate.
A passing run counts a row only if every listed harness succeeds. Report
direct and partial counts separately. Never sum them as a correctness score.
Unlinked harnesses can check additional implementation invariants.

## [Header](dns-header.md) and [names](dns-names.md)

| Rule | Scope | Kani harnesses | Boundary or gap |
| --- | --- | --- | --- |
| HDR-R01 | Partial | rejects_short_headers reads_six_fields_in_network_order ignores_bytes_after_the_header serializes_exactly_twelve_bytes | Header slices through 65,535 bytes. Excludes all possible message producers. |
| HDR-R02 | Direct | reads_six_fields_in_network_order serializes_exactly_twelve_bytes | Every 12-byte input and every representable header at the codec boundary. |
| HDR-R03 | Direct | reads_six_fields_in_network_order matches_wire_positions preserves_every_wire_word preserves_every_field_combination opcode_constructor base_rcode_constructor | All field encodings including unknown four-bit values. |
| HDR-R04 | Partial | outgoing_clears_only_z reports_z_only_on_responses reply_echoes_query_fields | Outgoing and reply constructors. No server request handler. |
| HDR-R05 | Direct | reply_echoes_query_fields | Every query header at the reply constructor. |
| NAM-R01 | Partial | every_name_token decodes_maximum_label | All token widths, selected complete names. |
| NAM-R02 | Partial | label_and_name_limits encodes_maximum_label decodes_maximum_label | Length arithmetic and one maximum label, not arbitrary compositions. |
| NAM-R03 | Partial | expands_binary_suffix active_question_cycle flight_key_identity folded_cache_bytes | Selected binary labels, single-octet equality and all expanded lengths for hash input. |
| NAM-R04 | Partial | pointer_targets_strictly_decrease pointer_encoding_is_lossless rejects_a_label_pointer_cycle compresses_an_entire_name nested_pointers_terminate | In a 20-byte packet, parse_name follows two fixed jumps and checks every 14-bit third target (unwind 5). [Regression](../tests/names.rs) covers an 8,187-pointer chain and a cycle. Arbitrary chains remain unproved. |
| NAM-R05 | Partial | expands_binary_suffix compresses_an_entire_name | Two concrete layouts with arbitrary label octets. |

## [Messages and SRV](dns-message.md) and [DNAME](dname.md)

| Rule | Scope | Kani harnesses | Boundary or gap |
| --- | --- | --- | --- |
| MSG-001 | Partial | field_boundaries count_never_wraps root_question_round_trip section_counts_and_opaque_bytes short_output_never_succeeds | Fixed sections and length arithmetic. |
| MSG-002 | Partial | only_previous_boundaries pointer_after_literal_target nested_replay_matches_validation cname_respects_encoded_length | Fixed pointer layouts. |
| MSG-003 | Direct | query_cardinality | Every opcode and question count at the cardinality check. |
| MSG-004 | Partial | ipv4_and_ipv6_lengths address_answer txt_partitions compressed_mx compressed_soa mx_wire_order soa_wire_order | Selected records, TXT up to three bytes. [MX and SOA writer fixtures](dns-message.md#mail-exchange-start-of-authority-and-suffix-selection) check the complete name bytes before switching storage. |
| MSG-005 | Partial | opaque_record_is_not_interpreted_as_a_name owner_compression_is_byte_exact longest_exact_suffix | Restricted types and payloads. The writer checks [fixed owner and suffix layouts](dns-message.md#checked-name-fixtures). |
| SRV-01 | Partial | srv_wire_fields reject_compressed_suffix literal_srv_output | Nine available RDATA bytes or a single pointer after one short label. [Checked writer fixture](dns-message.md#checked-name-fixtures). |
| SRV-02 | Partial | srv_wire_fields retained_srv | Decoded root and [one-label retention](dns-message.md#checked-name-fixtures). Client behavior is outside the library. |
| DN-01 | Partial | literal_target_only literal_dname_record reject_compressed_suffix | Short target inputs. Encoder behavior is tested separately. |
| DN-02 | Partial | strict_label_substitution binary_suffix_is_not_an_owner | Short names and a binary label boundary. |
| DN-03 | Partial | dname_requires_authority | After selection and substitution, one-byte target labels and supplied effective TTL. |
| DN-04 | Partial | restore_before_redirect restored_length_boundary | Synthesis versus follow and 254–257 byte reconstructed lengths. Excludes recursive calls. |
| DN-05 | Partial | restore_before_redirect restored_length_boundary | One hidden label and a one-label probe, including overflow. |

## [Resolution](recursive-resolution.md) and [minimisation](qname-minimisation.md)

| Rule | Scope | Kani harnesses | Boundary or gap |
| --- | --- | --- | --- |
| RES-01 | Partial | route_then_roots referral_preserves_parent strictly_closer_cut suffix_inside_binary_label_is_not_a_zone ds_stays_on_parent_side ordered_label_boundaries first_eligible_suffix referral_candidate apex_authority_selection | Selected cuts, single NS at a one-byte apex and route candidates before cache lookup. |
| RES-02 | Partial | address_expiry_and_fallback address_error_exhausts_cut exact_glue_for_a_sibling learned_ipv4_excludes_special_ranges learned_ipv6_is_global_unicast_only learned_address_admission distinct_servers_keep_their_order address_family_fallback apex_authority_selection apex_glue_selection full_address_set | One NS and IPv4 glue at a one-byte apex, one sibling shape and a full candidate list. Excludes arbitrary sections. |
| RES-03 | Partial | finish_or_redirect authority_and_error_rules address_admission cname_redirect owner_and_question_must_match two_aliases_with_authority alias_with_unrequested_address address_octets retained_bytes retained_names retained_soa | Classifier fixtures, action table and [record retention](recursive-resolution.md#retaining-records). Includes terminal and redirect transitions. Excludes arbitrary answer sections and full traversal. |
| RES-04 | Partial | lifetime_limits negative_at_root negative_with_parent_soa negative_with_soa unrelated_soa_and_wrong_type | All TTL pairs. [Root, parent and child apex SOAs and selected unrelated SOAs](../proofs/negative.rs) with [fixed section shapes](recursive-resolution.md#classifying-parsed-sections). |
| RES-05 | Partial | shared_work_base dispatch_preserves_shared_balance nested_spend_survives_resume first_attempt_limit shared_dependency_budget exhausted_dependency_budget root_order_and_deadline dependency_round_trip nested_address_restores_alias budget_is_monotone dispatch_budget_and_window active_question_cycle full_dependency_path first_attempt_identity | [Shared balances](resolution-limits.md#shared-query-accounting) at entry, fresh dispatch, replay and two suspended callers. Attempt cap, entry checks and deadline polling. Excludes full driver execution, clock sampling and I/O. |
| RES-06 | Direct | question_type_partition | All 16-bit types at the admissibility predicate. |
| RES-07 | Partial | stable_small_rrset address_set_lifetime | Equality patterns through eight values and TTL reduction for two A records. Excludes large-set hashing and cache publication. |
| QM-01 | Partial | binary_labels_are_indivisible first_eligible_suffix original_or_probe_question | Suffix selection and route ordering. Excludes the route map. |
| QM-02 | Partial | progress_and_bounds ten_round_limit per_authority_disclosure budget_is_monotone dispatch_budget_and_window | Exact counts and per-request dispatch. Fallback paths remain open. |
| QM-03 | Partial | referral_preserves_parent probe_progress_and_alias_policy per_authority_disclosure | Probe action and per-authority progress. Checks one saved parent with a remaining server. |
| QM-04 | Partial | replay_only_same_authority first_attempt_identity | Admission and replay under a one-label authority. Excludes transaction map keying and shared cache separation. |
| QM-05 | Partial | probe_hint_scope | Every IP pair and ordered clock inputs at the reuse predicate. One-byte zones. Excludes map lookup and publication. |

## [Cache](dns-cache.md) and [local answers](special-use-names.md)

| Rule | Scope | Kani harnesses | Boundary or gap |
| --- | --- | --- | --- |
| CAC-R01 | Partial | flight_key_identity folded_cache_bytes single_bucket_scope paired_bucket_eviction | Full-length name hashing, single-label equality, name-wide and one- or two-type lookup. Excludes map lookup and promotion. |
| CAC-R02 | Partial | freshness_and_deadline joined_lookup_deadline | All ordered ticks represented as u64. No clock or locking proof. |
| CAC-R03 | Partial | flight_key_identity bounded_admission joined_lookup_deadline | Kani checks admission and follower decisions, excluding map mutation, wake-ups and scheduling. The [cache regression](dns-cache.md#verification) exercises four followers and at most one retry generation with real threads. |
| CAC-R04 | Partial | cache_scope_and_failure_lifetime consistent_publication dependency_admission single_bucket_scope | Scope, publication and bounded admission before map mutation. |
| CAC-R05 | Partial | cache_scope_and_failure_lifetime finite_failure_lifetime freshness_and_deadline consistent_publication | Error lifetimes, freshness and late failure admission. Excludes storage under contention. |
| CAC-R06 | Partial | route_then_roots referral_preserves_parent address_expiry_and_fallback zone_outage_requires_all_failures ds_stays_on_parent_side route_publication apex_glue_selection | Outage trigger, DS eligibility, expiry and replacement policy. Excludes actual map mutation and concurrent recovery. |
| CAC-R07 | Partial | bounded_admission consistent_publication dependency_admission paired_bucket_eviction | Capacity arithmetic starting at consistent counts. No lock or map mutation proof. |
| LOC-01 | Partial | loopback_by_type final_label_partition | All final labels, one prefix shape. Excludes network dispatch. |
| LOC-02 | Partial | no_public_resolution final_label_partition | All final labels, one prefix shape. Excludes network dispatch. |
| LOC-03 | Partial | no_public_resolution final_label_partition | All final labels, one prefix shape. Excludes network dispatch. |
| LOC-04 | Partial | no_public_resolution final_label_partition | All final labels and both settings. Excludes network dispatch. |
| LOC-05 | Partial | private_subnet_boundaries shared_address_space ipv6_local_prefixes documentation_reverse_prefix empty_zone_answers final_label_partition | Selected reverse ranges and every type at the apex decision. |

## [Transport](dns-transport.md) and [EDNS](edns.md)

| Rule | Scope | Kani harnesses | Boundary or gap |
| --- | --- | --- | --- |
| TR-R01 | Partial | independent_id_and_port creates_standard_iterative_query root_question_round_trip upstream_wire_query | Draw mapping and complete frame for 1–255 name bytes. Excludes actual sends. |
| TR-R02 | Partial | bounded_bind_retries independent_id_and_port | Up to 16 collisions. Assumes random draws and bind callbacks. |
| TR-R03 | Partial | root_response_match one_label_udp_action arbitrary_question_fields response_label_case | [All expanded lengths](../proofs/query_wire.rs) for offsets and fields through 271 packet bytes. Name matching on root, one-byte and 63-byte labels. |
| TR-R04 | Partial | one_label_udp_action udp_size_gate upstream_wire_query write_every_byte_once tcp_length_field receive_sequence | Two UDP replies and one TCP callback, query frame, six-byte writes and length decoding. No socket proof. |
| TR-R05 | Partial | udp_size_gate one_tcp_frame tcp_length_field receive_sequence | Datagram limits, short streams, all prefixes on immediate EOF. Two UDP replies with abstract validation and optional TCP completion. |
| TR-R06 | Partial | absolute_deadline one_legacy_retry | Simulated countdown through three ticks and deadline reuse during fallback. |
| ED-01 | Direct | upstream_wire_query | Exact outgoing frame for every ID, type and 1–255 name bytes with EDNS enabled at the encoder. |
| ED-02 | Partial | extended_code_and_fallback reject_named_opt option_framing | Placement and duplicate checks, options up to eight bytes. |
| ED-03 | Partial | extended_code_and_fallback wire_address_with_opt | Code composition and wire admission of a root A reply with OPT. Excludes retry scheduling and cache mutation. |
| ED-04 | Partial | extended_code_and_fallback one_legacy_retry | Fallback decision, attempt count and deadline preservation. Assumes the callback reports the decision correctly. |

## Resolution limits

[Contract](resolution-limits.md) · [Independent acceptance suite](../evals/limits/README.md).
The counter proofs check individual transitions. Driver and socket integration
are exercised separately on loopback.

| Rule | Scope | Kani harnesses | Boundary or gap |
| --- | --- | --- | --- |
| WRK-01 | Partial | initial_allowance | All u16 values at construction. Driver creates the owner. |
| WRK-02 | Partial | step_preserves_accounting | Counter transition. [Verus checks the scheduler](resolution-limits.md#verus-evidence-for-wrk-02-and-end-01) under a callback contract. |
| WRK-03 | Direct | budget_is_monotone step_preserves_accounting | All counter states at the work transition. |
| WRK-04 | Partial | step_preserves_accounting | Zero and last-unit transitions. Driver return path excluded. |
| WRK-05 | Partial | child_can_spend_last_unit_before_parent_resumes | One child borrows the parent counter. |
| QRY-01 | Partial | permit_lifecycle | Bound callback arguments for a fixed endpoint and root name. |
| QRY-02 | Partial | reservation_transition permit_lifecycle dispatch_budget_and_window | Arbitrary starting balance, selected keys, drop and error outcomes. |
| QRY-03 | Partial | reservation_transition permit_lifecycle | Balance checks and callback invocation. Move semantics checked separately by compile-fail examples. |
| QRY-04 | Partial | fallback_permit one_legacy_retry | UDP then TCP and EDNS retry control checked separately. |
| QRY-05 | Partial | fallback_permit permit_lifecycle shared_work_base dispatch_preserves_shared_balance nested_spend_survives_resume | Arbitrary starting balances, one fresh key and replay, or two distinct keys across a resumption. Excludes arbitrary retry histories and custom transports. |
| RET-01 | Partial | retry_identity | One-octet labels, IPv4, both transports and arbitrary types. |
| RET-02 | Partial | retry_initialisation retry_transition_and_resumption | All retry limits and admissible counts in a two-entry table. |
| RET-03 | Partial | retry_transition_and_resumption fallback_permit | Two protocols share one ledger. |
| RET-04 | Partial | retry_transition_and_resumption | Both positions of two existing keys. Driver ownership excluded. |
| TIM-01 | Partial | absolute_deadline_and_validation | Duration clock, excludes actual locks and waits. |
| TIM-02 | Partial | exchange_preserves_deadline_and_enforces_expiry | Opening a window preserves the original end. |
| TIM-03 | Partial | exchange_preserves_deadline_and_enforces_expiry dispatch_budget_and_window one_legacy_retry | Arithmetic and selected fallback paths. |
| TIM-04 | Partial | permit_lifecycle absolute_deadline | Issuance, consumption and timed operation checks. Excludes OS scheduling and cache waits. |
| END-01 | Partial | step_preserves_accounting | Counter transition. [Verus bounds the loop](resolution-limits.md#verus-evidence-for-wrk-02-and-end-01). Concrete callbacks and cleanup are outside the proof. |

## [Sandbox destination policy](egress.md)

| Rule | Scope | Kani harnesses | Boundary or gap |
| --- | --- | --- | --- |
| EGR-01 | Open | - | Default denial and invalid rule handling have regression tests only. |
| EGR-02 | Open | - | Host syntax and wildcard matching have regression tests only. |
| EGR-03 | Partial | egress_prefix_membership | All valid IPv4 and IPv6 prefix lengths and addresses. Excludes parsing, normalization, interval merging and search. |
| EGR-04 | Open | - | Tests cover concurrent readers and replacement. No concurrency proof. |
| EGR-05 | Open | - | Loopback integration test covers authorization and TCP dialing. No proof of locking or OS socket behavior. |
| EGR-06 | Open | - | Tests cover denial before resolution, replacement during resolution, socket failures and HTTP status classification. No proof of host callbacks or diagnostics. |
| EGR-07 | Open | - | Deterministic tests for diagnostic inference, stage isolation, expiry and eviction. No proof of causality or deployment-specific sampling. |
