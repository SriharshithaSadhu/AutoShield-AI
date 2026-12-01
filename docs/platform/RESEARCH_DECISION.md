# Literature-to-contribution decision — 30 November 2026

The product amendment supersedes the earlier frontend restriction. Research and application engineering can proceed together where interfaces are stable. It does not convert an unqualified detector into a reliable deployment or establish a new algorithm.

## Verification scope

The twelve supplied references are tracked individually in [the evidence registry](literature_registry.json). Publisher/author sources were checked where accessible. Crossref metadata is separately saved in [reference_metadata.json](reference_metadata.json). A failed metadata lookup is not evidence that a paper does not exist. Restricted full texts, uninspected supplements and unknown implementation licenses remain explicitly unresolved. No third-party implementation from these new references was copied.

This is a focused initial comparison, not a completed systematic review or twelve complete reproductions. The base-paper repository and our existing implementations were inspected; additional full-method reproductions are future work.

## Comparison and engineering implications

| References | Already addressed in prior work | Our implementation / gap | Decision |
|---|---|---|---|
| P01 Yang & Shami | Feature/model/hyperparameter automation and competing objectives | Reproduction, reusable search and matched-budget comparisons already exist | Attributed baseline; no fresh AutoML/MOPSO novelty claim |
| P02 AutoAI-IDS | Model recommendation through meta-learning is its stated topic | Author code inspected: seeded 80/20 split; no code license found; no product recommender | No code reuse; full-method reproduction pending |
| P03 AutoML review | Documents dataset/evaluation/deployment shortcomings | Extensive reproducibility and negative-result archive | Quality standard, not a new algorithm |
| P04/P05 generalization | Semantic compatibility and domain-transfer failures | Our mixed-environment and context studies fail the strict operating point | Preserve failures; do not claim transfer reliability |
| P06 Jeon & Kim | Retraining ladder, operating-point checks and diversity-aware withholding | Historical experiments overlap; new product does not automatically adapt | Need exact protocol comparison before method integration |
| P07 certified operating points | Statistical threshold eligibility, recall/precision and alert-budget reasoning | Current replay is dependent, shifted and duplicated; no unconditional certificate | Show measured rates, keep unsupported guarantees unavailable |
| P08 monitoring audit | Confidence/agreement can certify a blind detector | UI leaves live accuracy/recall/FPR unknown; binary alarms are unverified | Explicit uncertainty is required, not a novelty claim |
| P09 SCALA-NIDS | Closed-loop adaptation with safety/fallback validation | Similar architectural ideas are established; no LLM advisor implemented | Do not rename this as our new adaptation method |
| P10 DAMSA-SMS | Hard eligibility before Pareto/ranking and sensitivity analysis | Existing constraints/Pareto code reusable; current model promotion is blocked | Resource measurements still need same-hardware comparison |
| P11/P12 delayed updates | Reject-option learning, delayed labels and active-learning evaluation | Existing review experiments retained; UI records feedback provenance | A queue alone is not active learning or proven label efficiency |

P09's DOI is `10.1016/j.eswa.2026.133614`; it is indexed in a 2027 journal issue with earlier online availability. P07's full title concerns precision under base-rate uncertainty as well as false alarms. P10 explicitly lacks comparable experimental compute/energy measurements; its conceptual hardware relevance must not be reported as measured savings.

## Observability-aware AutoML: reject the broad novelty claim

For fixed observed feature groups g, let b_g and a_g be benign and attack counts. Any classifier using only that representation assigns the same deterministic decision to identical vectors. Allowing randomized group decisions q_g in [0,1] gives the empirical relaxation

    maximize  sum_g a_g q_g / A
    subject to sum_g b_g q_g <= alpha B,  0 <= q_g <= 1.

This is a fractional-knapsack / Neyman–Pearson allocation on empirical masses: take attack-only groups at no empirical false-positive cost, then descending a_g/b_g, with at most a fractional boundary group. It upper-bounds deterministic empirical recall at the stated empirical FPR budget. It is not a new general optimization result.

It does **not** upper-bound future recall under a new distribution. Unseen groups, noisy labels, changed feature definitions, legitimate additional observations and dependence invalidate that extrapolation. The older 4.68% scanning ceiling is scoped to the audited training records, family and representation; it does not certify inability to detect later password/XSS traffic. Scores from fitted classifiers are still narrower evidence than representation-level limits.

Neyman–Pearson classification and sampling requirements are established: [Tong et al., JMLR 2020](https://jmlr.org/beta/papers/v21/18-577.html), [Rigollet & Tong, JMLR 2011](https://jmlr.org/papers/v12/rigollet11a.html). Bayes-error estimation also has substantial prior art; [Wisler et al.'s density-functional approach](https://arxiv.org/abs/1702.06516) is one example, not an exhaustive review. No population bound or new search-termination theorem was derived in this milestone.

**Decision:** retain empirical ambiguity analysis as an advisory data diagnostic. Do not terminate useful searches or advertise a new observability-aware AutoML algorithm based on it. A narrower novel mechanism has not survived verification yet; no large training campaign is justified now.

## Defensible next system-level hypothesis

Can evidence-qualified lifecycle integration reduce invalid deployment attempts and operator ambiguity, while preserving reproducible replay, relative to a scorer plus an unqualified dashboard? This is an engineering/research question, not yet a publication result. The present vertical slice makes that hypothesis executable through persistent replay, explicit unqualified states, source-linked metrics, authenticated review and audit events.

Next evaluate integrity of decision traces, missing-evidence behavior, restart handling, alert delivery and full lifecycle cost against a simple scorer. Detection improvement remains separately unresolved; a polished application cannot compensate for poor discrimination.
