# 5G PASTA Threat Modelling: Analysis Artifact

Machine-readable data and exact-inference code for the 35-node Bayesian
Attack Graph (BAG), shared by two companion papers: "PASTA-Based 5G Network
Threat Modelling: ATT&CK-Mapped Kill Chains for NSA and SA Deployments"
(threat catalogue, OWASP scoring, perturbation analysis) and
"Deployment-Conditional Risk Propagation in 5G: Exact Bayesian Attack Graph
Inference over an ATT&CK-Mapped Threat Catalogue" (priors, posteriors,
sensitivity, mitigation leverage).

## Threat catalogue, scoring and independent re-scoring

Everything the paper "PASTA-Based 5G Network Threat Modelling: ATT&CK-Mapped
Kill Chains for NSA and SA Deployments" refers to as the open artifact:

| File | Description |
|---|---|
| `threat-model/threat_catalogue.csv` | The 15 threats (T01 to T15): component, deployment mode, FiGHT v3.1.0 technique(s), Enterprise ATT&CK v20.1 identifier(s) with mapping type (direct or analogical), exact Likelihood and Impact, severity class |
| `threat-model/evidence_matrix.csv` | Per threat: the published study behind the evidence level (E1 to E4), what it showed, where the evidence stops, and the FiGHT status of the mapped technique |
| `threat-model/threat_overlaps.csv` | Threats that share a mechanism or a source and are not independent observations |
| `threat-model/kill_chains.json` | The two kill chains (one per mode): stage, FiGHT tactic and technique, catalogue threat or supporting technique, evidence |
| `threat-model/mitigation_mapping.csv` | Per threat: pre-mitigation scores, the TS 33.501 (V17.8.0) control cited in the paper, and the post-mitigation values, which are illustrative residual estimates |
| `threat-model/rubric.md`, `threat-model/rubric_anchors.csv` | Scoring rubric: OWASP anchors for the 16 sub-factors, the common scenario, the rule for intermediate values and the authors' reading notes for 5G |
| `threat-model/score_rationale.csv` | Reasoning recorded by the authors for two representative sub-factor scores per threat (for T08 one statement covers all sixteen); 28 of the 240 scores individually, as in Supplementary S11. Six statements that do not fit the OWASP definition of their sub-factor are marked in the text; the scores were left as recorded |
| `threat-model/score_provenance.csv` | One row for each of the 240 scores: the OWASP anchor at that score or the nearest anchors below and above it, the threat-level source and evidence level, and the recorded reasoning where there is one. It states what is on record for each score; it does not supply a reason where none was recorded |
| `threat-model/panel_scores.csv`, `threat-model/panel_mapping.csv` | Independent re-scoring by four practitioners who are not authors (coded E1 to E4): the 240 pre-mitigation sub-factor scores of each rater, the post-mitigation scores where the rater changed them, the unsure flags, and the FiGHT techniques each rater selected. Anonymised; no names or free-text notes |
| `threat-model/panel_per_threat.csv`, `threat-model/panel_per_factor.csv` | Panel means, bootstrap intervals, class of the panel mean and its stability under resampling of the raters; agreement coefficients for each sub-factor. See Section 6.1 and Supplementary S13 of the paper for the method and for the limits of this exercise (small panel, unsupervised sessions, AI assistance not excluded) |
| `owasp_scoring.csv` | The 240 sub-factor scores (15 threats x 16 sub-factors) with group averages |
| `owasp_perturbation.py` | Severity classes under the OWASP matrix, uniform shifts from -3 to +3 with the class of each threat, Monte Carlo perturbation, correlated SA Likelihood scenario |

The files under `threat-model/` are exported from the LaTeX tables of the paper, so
they cannot drift from it. The scores are the authors' expert judgement; the
paper reports how the classes move under scoring error and does not claim that
the scores are validated. Written reasoning exists for representative scores only
(`threat-model/score_rationale.csv`); for the other scores the artifact gives the
score and the rubric anchor it was read against.

To reproduce the classification and sensitivity results of the paper:

```bash
python3 owasp_perturbation.py
```

## Contents

| File | Description |
|---|---|
| `attack_graph.json` | 35 nodes (4 layers: initial state, vulnerability, compromise, impact) + 53 directed enablement edges + parameters + technique mappings (FiGHT v3.1.0 primary, Enterprise ATT&CK v20 secondary) |
| `edge_list.csv` | The 53 edges as (source, target, logic, label) rows |
| `probability_matrix.csv` | Prior for every node with its source (Eq. 3 from OWASP Likelihood, or uninformative 0.5) + Noisy-OR parameters |
| `cnf_cpt.csv` | Full 64-entry conditional probability table of C-NF (six parents) |
| `owasp_scoring.csv` | 15 threats x 16 OWASP sub-factor scores + aggregates (TAF, VF, TI, BI, Likelihood, Impact) |
| `mitigation_scoring.csv` | 15 threats x pre-/post-mitigation Likelihood/Impact + 3GPP control reference and rationale (paper Table `tab:mitigation`) |
| `simulation.py` | Self-contained exact inference engine (min-degree variable elimination) |
| `sensitivity.py` | Prior-perturbation analysis: ±10% and ±20% on all 15 vulnerability priors |
| `mitigation_leverage.py` | Mitigation-leverage sweep: each vulnerability prior in turn reduced to 0.05; ranks all 15 threats by aggregate impact-node reduction (reproduces the invariant top-5 set) |
| `root_prior_sensitivity.py` | Impact posteriors under IS-INSIDER/IS-PHYSICAL varied over {0.2, 0.5, 0.8} (nine configurations) |
| `owasp_perturbation.py` | Flat-score classification analysis under the OWASP severity matrix: uniform shift from −3 to +3 with per-threat classes, independent Monte Carlo perturbation of all 240 sub-factors (steps ±1 and −1/0/+1; fixed seed, 100,000 replicates by default), and a correlated SA Likelihood scenario |
| `build_data_files.py` | Regenerates all data files above from the model definitions |

## Model

- Priors: OWASP Likelihood scores mapped through min-max normalisation with
  epsilon smoothing, `P = eps + (1 - 2*eps) * (L - L_min) / (L_max - L_min)`
  with `L_min = 4.6`, `L_max = 7.2`, `eps = 0.01` (Eq. 3 of the paper);
  all non-vulnerability priors are uninformative 0.5.
- CPTs: Noisy-OR canonical parameterisation (Eq. 4),
  `P(X=T | parents) = 1 - (1 - lambda) * prod(1 - p_X * w)` with
  leak `lambda = 0.05`, gate weight `w = 0.85`, and child-centric
  `p_X` equal to the child node's own prior.
- Inference: exact, per-node variable elimination with min-degree ordering
  (35 binary variables; induced treewidth <= 6).

## Requirements

Python 3.8+ with the standard library only. No third-party dependencies.

## Usage

```bash
python3 simulation.py --validate   # reproduce all 35 published posteriors
python3 simulation.py              # print all 35 posteriors
python3 sensitivity.py             # prior-perturbation robustness analysis
python3 build_data_files.py        # regenerate the data files
```

`simulation.py --validate` must terminate with `worst |delta| <= 0.0051`
against the paper's Table of posteriors (tolerance reflects the paper's
two-decimal display rounding).

## Sensitivity summary

Perturbing all 15 vulnerability priors simultaneously by ±10% and ±20%
(clamped to [0.01, 0.99]) preserves: the impact-node ranking
(I-SERVICE > I-DATA > I-PRIVACY > I-INTEGRITY), the structure of both
what-if mitigation scenarios, and the top-5 mitigation set
{V-T05, V-T02, V-T06, V-T09, V-T01}. Absolute posteriors shift by at most
0.029 under ±20%. The leading pair V-T05/V-T02 differs by ~4% at baseline
and swaps order under the −10% scenario.

The mitigation-leverage sweep (`mitigation_leverage.py`, prior in turn set
to 0.05) reproduces the invariant top-5 set above from first principles;
the V-T01 and V-T04 rows reproduce the two published what-if tables.
V-T12's baseline prior (0.01) lies below the sweep value, so its row
quantifies a small increase (−0.004 aggregate) rather than a reduction.
The root-prior sweep (`root_prior_sensitivity.py`) keeps I-SERVICE
highest and I-INTEGRITY lowest in all nine configurations; the middle
pair (I-PRIVACY, I-DATA) swaps in three of nine, tracking whether
physical-RAN or insider paths dominate. The flat-score perturbation analysis
(`owasp_perturbation.py`) is a Monte Carlo analysis, not a bootstrap, and
it is not a model of how experts actually disagree. With independent
steps of ±1 it keeps at least one 4G legacy threat CRITICAL in 94.7% of
replicates and SA CRITICAL-free in 74.1% (joint: 70.1%); with steps of
−1, 0 and +1 the figures are 97.4%, 83.5% and 81.2%. Raising the SA
Likelihood sub-factors together by 0.5, 1.0 and 1.5 moves one, three and
five SA threats to CRITICAL. Severity classes follow the OWASP overall
severity matrix.

## License

MIT (see `LICENSE`). Threat descriptions and scoring reflect the
accompanying paper; the OWASP sub-factor scores are the authors' expert
judgement against the published OWASP Risk Rating rubric.
