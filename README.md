# 5G PASTA Threat Modelling: Analysis Artifact

Machine-readable data and analysis code for the paper "Non-Standalone
versus Standalone 5G: A Deployment-Aware, Evidence-Graded PASTA Threat
Model with FiGHT- and ATT&CK-Mapped Kill Chains": the threat catalogue
with its evidence matrix and kill chains, the OWASP sub-factor scoring with its
sensitivity analyses, and the independent re-scoring by four practitioners.

## Threat catalogue, scoring and independent re-scoring

Everything the paper refers to as the open artifact:

| File | Description |
|---|---|
| `threat-model/threat_catalogue.csv` | The 15 threats (T01 to T15): component, deployment mode, FiGHT v3.1.0 technique(s), Enterprise ATT&CK v20.1 identifier(s) with mapping type (direct or analogical), exact Likelihood and Impact, severity class |
| `threat-model/evidence_matrix.csv` | Per threat: the published study behind the evidence level (E1 to E4), what it showed, where the evidence stops, how closely the evidence matches the threat (Direct, Partial or Analogous), and the FiGHT status of the mapped technique |
| `threat-model/threat_overlaps.csv` | Threats that share a mechanism or a source and are not independent observations |
| `threat-model/kill_chains.json` | The two kill chains (one per mode): stage, FiGHT tactic and technique, catalogue threat or supporting technique, evidence |
| `threat-model/mitigation_mapping.csv` | Per threat: pre-mitigation scores, the TS 33.501 (V17.8.0) control cited in the paper, and the post-mitigation values, which are illustrative residual estimates. Where no clause addresses a threat directly the nearest clause is named and marked as such. Only Likelihood and Impact are recorded; the re-rated sub-factor scores were not retained |
| `threat-model/rubric.md`, `threat-model/rubric_anchors.csv` | Scoring rubric: OWASP anchors for the 16 sub-factors, the common scenario, the rule for intermediate values and the authors' reading notes for 5G |
| `threat-model/score_rationale.csv` | Reasoning recorded by the authors for two representative sub-factor scores per threat (for T08 one statement covers all sixteen); 28 of the 240 scores individually, as in Supplementary S11. Six statements that do not fit the OWASP definition of their sub-factor are marked in the text; the scores were left as recorded |
| `threat-model/score_provenance.csv` | One row for each of the 240 scores: the OWASP anchor at that score or the nearest anchors below and above it, the threat-level source and evidence level, and the recorded reasoning where there is one. It states what is on record for each score; it does not supply a reason where none was recorded |
| `threat-model/panel_scores.csv`, `threat-model/panel_mapping.csv` | Independent re-scoring by four practitioners who are not authors (coded E1 to E4): the 240 pre-mitigation sub-factor scores of each rater, the post-mitigation scores where the rater changed them, the unsure flags, and the FiGHT techniques each rater selected. Anonymised; no names or free-text notes |
| `threat-model/panel_per_threat.csv`, `threat-model/panel_per_factor.csv` | Panel means, bootstrap intervals, class of the panel mean and its stability under resampling of the raters; agreement coefficients for each sub-factor. See Section 6.1 and Supplementary S13 of the paper for the method and for the limits of this exercise (small panel, unsupervised sessions, AI assistance not excluded). The raters saw T14 under its earlier label, "SUPI De-anonymisation", with the same description; `panel_mapping.csv` was compared with the mapping fixed before the responses, in which T05 was mapped to FGT1190 |
| `owasp_scoring.csv` | The 240 sub-factor scores (15 threats x 16 sub-factors) with group averages |
| `owasp_perturbation.py` | Severity classes under the OWASP matrix, uniform shifts from -3 to +3 with the class of each threat, Monte Carlo perturbation, correlated SA Likelihood scenario |
| `owasp_impact_weight.py`, `threat-model/impact_weight_sensitivity.csv` | Sensitivity of the classes to the weight of business impact, Impact(w) = (1 - w) TI + w BI for w = 0, 0.25, 0.5, 0.75 and 1, for the authors' scores and for the panel mean (Supplementary S15); technical and business impact of authors and panel; rank agreement (Spearman, Kendall); group means with and without the cross-mode threat T14; order of the threats under the uniform shift. The script writes the CSV |

The catalogue, evidence, overlap, kill chain, mitigation, rationale and provenance
files under `threat-model/` are exported from the LaTeX tables of the paper, so
they cannot drift from it; the panel files come from the raters' responses and
`impact_weight_sensitivity.csv` is written by its script. The scores are the authors' expert judgement; the
paper reports how the classes move under scoring error and does not claim that
the scores are validated. Written reasoning exists for representative scores only
(`threat-model/score_rationale.csv`); for the other scores the artifact gives the
score and the rubric anchor it was read against.

To reproduce the classification and sensitivity results of the paper:

```bash
python3 owasp_perturbation.py
```

```bash
python3 owasp_impact_weight.py
```

The paper computes Impact as the mean of technical and business impact. The
OWASP methodology prescribes technical impact alone when no business
information is available; under that rule no threat is CRITICAL. The second
script shows which classes depend on this choice.

## Archived version

Version 1.0.0 is archived on Zenodo:
[10.5281/zenodo.25531777](https://doi.org/10.5281/zenodo.25531777).

## Requirements

Python 3.8+ with the standard library only. No third-party dependencies.

## License

MIT (see `LICENSE`). Threat descriptions and scoring reflect the
accompanying paper; the OWASP sub-factor scores are the authors' expert
judgement against the published OWASP Risk Rating rubric.
