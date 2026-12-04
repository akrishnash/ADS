# Aegis-IDS: An Explainable Hybrid Pipeline for Unsupervised Network Anomaly and DDoS Detection

**Authors:** Aegis-IDS Research Group *(replace with author names and affiliation before submission)*
**Date:** December 2026
**Artifact:** Source code, trained models, and evaluation scripts are released openly.

> *Author note:* every quantitative result in this paper is drawn directly from the evaluation
> artifacts in `project/models/*.json` and `docs/`. We deliberately report the **honest live-network
> and benchmark numbers** and do **not** repeat the leakage-inflated 99.55% figure from an earlier
> supervised draft (see §7.3 and `docs/leakage_report.md`).

---

## Abstract

Signature-based network intrusion detection fails against zero-day and spoofed attacks, while
purely unsupervised anomaly detectors suffer from high false-alarm rates and, critically, give
analysts no reason *why* a flow was flagged. We present **Aegis-IDS**, a fully unsupervised,
explainable intrusion-detection pipeline that fuses three complementary detection tracks:
(1) a calibrated **Isolation Forest + Autoencoder** ensemble that scores each flow without labels;
(2) a transparent **signature rule engine** that classifies flagged flows into DDoS sub-types
(SYN/ACK/UDP/ICMP/HTTP floods, amplification, Slowloris, brute force, port scan, exfiltration);
and (3) a **window-level aggregate detector** that tracks source cardinality over 5-second
sub-windows to catch distributed, IP-spoofed floods that per-flow models miss. A **hybrid fusion**
stage combines the unsupervised ML probability with the rule verdict into a single, explainable
3-tier decision — *Normal*, *Suspicious* (ML anomaly, no signature), and *Attack* (signature
confirmed, boosted on ML agreement) — recording which source drove every alert. On the CICDDoS2019
benchmark the ensemble + rule engine attains **88.1% accuracy, 99.6% precision, and 86.0% recall**,
with **99.7% sub-type segregation accuracy** among detected flows. On a live, self-captured attack
trace the hybrid fusion reaches **94.6% balanced accuracy and 100% attack recall**, versus
87.1%/76.9% for ML alone and 57.5%/23.1% for rules alone — demonstrating that fusion recovers the
recall each track loses in isolation while keeping decisions interpretable.

**Keywords:** network intrusion detection, unsupervised anomaly detection, Isolation Forest,
autoencoder, DDoS, explainability, decision fusion, SOC.

---

## 1. Introduction

Network intrusion detection systems (NIDS) have historically relied on *signatures* — curated
patterns of known attacks. Signatures are precise but brittle: they cannot recognise zero-day
exploits or novel botnet variants, and attackers routinely evade them with spoofing and
fragmentation. *Anomaly-based* detection offers an alternative: model normal traffic and flag
deviations, with no need for labelled attack data. In practice, two obstacles have limited adoption:

1. **False alarms and missed attacks.** Unsupervised detectors on realistic traffic typically reach
   only 55–75% recall while raising enough false positives to cause alert fatigue.
2. **Opacity.** When an anomaly fires, the analyst cannot see *why*. A bare anomaly score is not
   actionable in a Security Operations Center (SOC).

A further, subtler failure appears when models validated on *pre-processed benchmark flows* are
deployed on *live packet captures*. Distributed, spoofed floods arrive as thousands of 1-packet
flows; each flow, viewed alone, looks benign, so a per-flow model that scored well on CICDDoS2019
can collapse to near-random balanced accuracy on the wire (§7).

Aegis-IDS addresses all three problems with a layered design and a transparent fusion rule. Our
contributions are:

- **A three-track unsupervised pipeline** (ensemble ML, signature rules, window-level aggregation)
  in which each track covers the others' blind spots, requiring **no labels at inference**.
- **An explainable hybrid-fusion decision** that merges the ML probability and the rule verdict into
  a 3-tier label and records the deciding source (`ML`, `RULE`, or `ML+RULE`), plus per-alert
  TreeSHAP attributions.
- **An honest, reproducible evaluation** on CICDDoS2019 and a live self-captured attack trace,
  including a controlled **ML-only vs rule-only vs hybrid** comparison, and an explicit analysis of
  the benchmark-to-live generalisation gap and of data-leakage pitfalls in prior work.

---

## 2. Related Work and Background

**Isolation Forest (iForest)** isolates points via random recursive partitioning; anomalies, being
few and different, isolate in fewer splits and so receive shorter expected path lengths. It is fast,
scales near-linearly, and needs no labels. **Autoencoders** learn to reconstruct normal traffic; a
high reconstruction error on an unseen flow signals anomaly. The two heads make largely independent
errors on flow data, which motivates ensembling them.

**Signature / rule engines** (e.g. Snort, Suricata) classify traffic with high precision but no
generalisation. **Supervised hybrids** (e.g. iForest score fed into XGBoost) can score extremely
highly on benchmarks, but such numbers are frequently inflated by temporal or flow-identity
**leakage** between train and test splits; we treat them with caution (§7.3).

**Explainability** via SHAP (SHapley Additive exPlanations) attributes a model output to its input
features. We use TreeSHAP over the Isolation Forest to produce per-alert feature attributions such as
*"flagged because `flow_byts_s` contributed 0.71 and `rst_flag` 0.43."*

---

## 3. System Architecture

Aegis-IDS ingests either a live interface (via Scapy/Npcap) or offline `.pcap`/`.csv`/`.parquet`,
groups packets into bidirectional flows, extracts a compact feature vector, and routes each window
through three detection tracks that converge in a fusion/decision layer.

```
            Live NIC / PCAP / CSV / Parquet
                        │
          Flow generation + feature extraction
          (10 core flow features per 5-tuple)
                        │
        ┌───────────────┼────────────────────────┐
        ▼               ▼                         ▼
  Stage 1: ML      Stage 2: Rule        Stage 1b: Window Aggregate
  IF + Autoencoder signature engine     (5 s sub-windows, source
  (calibrated      (DDoS sub-types)      cardinality → volumetric
   union score)                          DDoS)
        └───────┬───────┘                         │
                ▼                                  │
      Hybrid fusion (3-tier verdict) ◄─────────────┘
      Normal / Suspicious / Attack  (+ source tag, SHAP)
                        │
              FastAPI backend + React SOC dashboard
```

### 3.1 Feature extraction

Each flow is summarised by ten features chosen for live-capture robustness:
`flow_byts_s`, `flow_pkts_s`, `fwd_bytes`, `bwd_bytes`, `total_pkts`, `syn_flag`, `rst_flag`,
`fin_flag`, `flow_duration_s`, and `pkt_len_mean`. A separate `ack_flag` count is carried to the rule
engine (its omission was a bug we fixed; see §5.3). Highly skewed rate features are `log1p`-compressed
and standardised with a `StandardScaler` fitted at training time.

---

## 4. Stage 1 — Unsupervised Ensemble

### 4.1 Scores

For a scaled flow $x$, the Isolation Forest yields a raw anomaly score
$s_{\mathrm{IF}}(x) = -\,\texttt{score\_samples}(x)$ (higher = more anomalous), and the Autoencoder
yields reconstruction error $s_{\mathrm{AE}}(x) = \lVert x - \hat{x} \rVert_2^2$.

### 4.2 Calibration

Each raw score is mapped to a pseudo-probability in $[0,1]$ by a piecewise-linear ramp anchored on
the *training* distribution (labels are used **only** to place anchors; inference is label-free):

$$
c(s) = \mathrm{interp}\big(s;\ [\ell, m, h],\ [0.0, 0.5, 1.0]\big),
$$

where $\ell$ = median of normal scores, $m$ = 99th percentile of normal scores (so the default
threshold $0.5$ ≈ 1% benign false positives by construction), and $h$ = median of attack scores.
Anchors are forced strictly increasing. The fitted live-training anchors are, for IF
$(\ell,m,h)=(0.440,0.663,0.886)$ and for AE $(0.097,1.291,2.484)$.

### 4.3 Union fusion of the two heads

The calibrated heads are combined by a union (max):
$p(x) = \max\big(c_{\mathrm{IF}}(s_{\mathrm{IF}}),\ c_{\mathrm{AE}}(s_{\mathrm{AE}})\big)$.
Because the heads are near-conditionally-independent on flow data, the union recovers attacks either
head alone would miss, at a modest false-positive cost that the downstream fusion then controls.

---

## 5. Stage 2 — Signature Rule Engine and Hybrid Fusion

### 5.1 Sub-type rules

A transparent, auditable rule engine classifies a flagged flow from protocol, TCP-flag mix, rates,
packet sizes, and directionality. Each rule returns `{attack_type, severity, confidence, evidence[]}`.
Rules (abbreviated):

| Sub-type | Core signature |
| :-- | :-- |
| SYN Flood | TCP, SYN-dominant ($\geq 50\%$), `ack ≤ syn/2` (half-open) |
| **ACK Flood** *(new)* | TCP, `ack ≫ syn`, one-way, high volume (conntrack exhaustion) |
| UDP Flood | UDP, high-rate, one-directional |
| ICMP Flood | ICMP, sustained high rate |
| Amplification | abused UDP service (DNS/NTP/SNMP/SSDP/Memcached…) + oversized replies |
| Slowloris | web port, long-lived, trickle rate, tiny packets |
| HTTP Flood | web port, established (`ack>0`), small requests at high rate |
| Brute Force | auth port (22/21/3389/445…), many small exchanges |
| Data Exfiltration | large one-way transfer ($>1$ MB) |

A **volume floor** (`MIN_FLOOD_PKTS = 15`) guards every rate-based rule against a duration-clamp
artifact: a 1-packet flow has its duration clamped to $10^{-4}$ s and so reports a spurious
~10 000 pkt/s. Without the floor, ordinary 1–3 packet LAN flows (DNS, mDNS, stray ACKs) would all be
mislabelled floods.

### 5.2 Hybrid fusion — a 3-tier verdict

The unsupervised probability $p$ and the rule verdict are fused into one explainable decision by
`fuse_ml_and_rule()`:

- **Attack** — a concrete signature matched at confidence $\geq 0.4$. Signatures are high-precision,
  so a rule hit is trusted even when ML is quiet; if ML also fires ($p \geq \tau$, default
  $\tau=0.5$) the two *agree* and the fused score is boosted,
  $\;\mathrm{score} = \min(0.99,\ \max(p, c_r) + 0.1\cdot\min(p, c_r))$.
- **Suspicious** — ML fires but **no** signature matches: the flow deviates from baseline yet matches
  no known attack, so it is surfaced for review rather than mislabelled an attack. A very strong ML
  anomaly ($p \geq 0.9$) escalates to *Attack (Unknown Anomaly)*.
- **Normal** — neither track fires.

Every alert records the deciding `source` (`ML`, `RULE`, `ML+RULE`, or `none`) and a natural-language
reason, so an analyst sees the rationale, not a bare score. Confirmed attacks are then aggregated into
**campaigns** (per-target, with source-IP entropy) that escalate many-source convergence to a
*distributed* DDoS label.

### 5.3 A correctness fix enabling the rules

The feature extractor historically dropped the `ack` count before the rule engine, so every flow was
seen with `ack = 0`. This silently disabled the HTTP-flood rule (which requires `ack > 0`) and made
SYN-flood's `ack ≤ syn/2` test trivially true, risking SYN-flood mislabels on normal established
connections. Restoring `ack_flag` (a rule-only feature; the ten ML features are unchanged) re-enables
correct SYN/ACK/HTTP discrimination.

---

## 6. Stage 1b — Window-Level Aggregate Detector

Distributed spoofed floods defeat per-flow models because each spoofed source produces a single
1-packet flow that looks benign. Aegis-IDS adds a **window aggregate** track: over rolling 5-second
sub-windows it measures per-target **source cardinality** and volume, and flags a *Volumetric DDoS*
when many distinct sources ($\geq 10$) converge on one victim. This track detects the attack at the
*window* level even when the per-flow subtype is only "Unknown Anomaly," and its campaign is surfaced
directly in the live alert feed so the attack is never invisible.

---

## 7. Evaluation

### 7.1 Datasets and setup

| Dataset | Role | Size |
| :-- | :-- | :-- |
| Live Wireshark capture (5 pcapng) | Unsupervised training | 3.28 M packets → 39 568 flows (414 × 30 s windows) |
| CICDDoS2019 | Benchmark (binary + sub-type) | 306 201 test flows (254 797 attack) |
| Live self-captured attack trace | Live hybrid evaluation | 87 × 5 s windows (13 attack, 74 benign) |

Models: Isolation Forest (`n_estimators=100`, `contamination=0.01`), Autoencoder
(`input_dim=10`, `latent_dim=4`, ReLU), trained unsupervised; calibration as in §4.2.

### 7.2 Benchmark results (CICDDoS2019)

Stage 1 ensemble + Stage 2 rules, binary detection over 306 201 flows:

| Metric | Value |
| :-- | :-- |
| Accuracy | **88.07%** |
| Precision | **99.63%** |
| Recall | 85.97% |
| F1 | 92.30% |
| Sub-type segregation accuracy (among detected) | **99.67%** |

Recall is strongly family-dependent (per-family, selected):

| Family | Recall | F1 | Notes |
| :-- | :-- | :-- | :-- |
| TFTP | 0.993 | 0.995 | strong |
| LDAP | 0.994 | 0.991 | strong |
| SNMP | 0.960 | 0.976 | strong |
| NTP | 0.914 | 0.954 | strong (121 k flows) |
| DNS | 0.694 | 0.815 | moderate |
| MSSQL | 0.404 | 0.573 | weak |
| UDP / UDPLag / Syn | ≤0.12 | ≤0.21 | weak — see §7.4 |

Precision is near-perfect (99.6%): when Aegis-IDS raises an alert it is almost always right; the
limitation is recall on a few reflection families whose flow statistics, after the benchmark's
column-stripping, closely resemble benign UDP.

### 7.3 Hybrid fusion vs. its parts (live attack trace)

The central claim — that fusing ML and rules beats either alone — is tested on the live trace (87
windows, 13 attack). All numbers from `attack_agg_eval.json`:

| Track | Balanced Acc. | Recall | Precision | FPR | F1 | TP/FP/TN/FN |
| :-- | :-- | :-- | :-- | :-- | :-- | :-- |
| Rule only | 0.575 | 0.231 | 0.333 | 0.081 | 0.273 | 3 / 6 / 68 / 10 |
| ML only | 0.871 | 0.769 | 0.833 | **0.027** | 0.800 | 10 / 2 / 72 / 3 |
| **Hybrid (fusion)** | **0.946** | **1.000** | 0.619 | 0.108 | 0.765 | **13 / 8 / 66 / 0** |

Rules alone miss 10 of 13 attack windows (spoofed floods evade per-flow signatures); ML alone misses
3; **the hybrid misses none (100% recall) and attains the best balanced accuracy (0.946).** The cost
is a higher raw false-positive rate (10.8%), which the 3-tier verdict mitigates in practice by routing
ML-only, signature-less flags to the *Suspicious* tier for review rather than paging as *Attack*.
Every attack type in the trace (SYN, ACK, HTTP, UDP) was detected at 100% by the aggregate/hybrid
track, with mean source cardinality of 800–1100 peers per attack window confirming the distributed
nature.

### 7.4 The benchmark-to-live generalisation gap

An earlier **per-flow-only** model scored 88.1% on CICDDoS2019 but **49.7% balanced accuracy
(≈coin-flip)** on live traffic, because spoofed 1-packet flows hide the volume signal. Adding the
window-aggregate track (§6) lifts live performance to the 0.95-balanced-accuracy regime of §7.3. This
gap is the paper's practical lesson: **benchmark accuracy does not transfer to the wire unless the
detector models cross-flow structure.** The weak CICDDoS UDP/Syn families in §7.2 are the same effect
viewed from the benchmark side.

---

## 8. Discussion

**Why fusion and tiers help.** Rules are precise but narrow; ML is broad but opaque and noisier.
Trusting a rule hit outright, treating a lone ML anomaly as *Suspicious*, and boosting on agreement
captures the strengths of each while making the noisy case (ML-only) visible without crying wolf.

**On inflated prior results.** A previous draft reported 99.55% accuracy for an IF→XGBoost supervised
hybrid on all 57 CICFlowMeter features. We do not carry that number forward: `docs/leakage_report.md`
documents how flow-identity and temporal leakage inflate such splits, and the supervised path has
since been removed. Our fully unsupervised pipeline reports lower but **trustworthy and
label-free** numbers.

**Limitations.** (1) Recall on a few UDP reflection families is low after benchmark column-stripping.
(2) The hybrid's raw FPR (10.8%) depends on the *Suspicious* tier being triaged, not auto-actioned.
(3) The live evaluation trace is modest (87 windows); broader live capture is future work.
(4) Retraining the ensemble requires the CTU-13 CSVs, which are not redistributed with the artifact.

---

## 9. Conclusion

Aegis-IDS shows that an unsupervised, explainable NIDS can be both accurate and actionable by fusing a
calibrated IF+Autoencoder ensemble, a transparent sub-type rule engine, and a window-level aggregate
detector into a single 3-tier verdict that records its own reasoning. The design closes the
benchmark-to-live gap that sinks per-flow-only models and, on a real attack trace, reaches 100% recall
at 0.946 balanced accuracy — beating ML-only and rule-only baselines while telling the analyst exactly
why each alert fired.

---

## References

1. Liu, F. T., Ting, K. M., Zhou, Z.-H. *Isolation Forest.* IEEE ICDM, 2008.
2. Lundberg, S. M., Lee, S.-I. *A Unified Approach to Interpreting Model Predictions (SHAP).* NeurIPS, 2017.
3. Sharafaldin, I., et al. *Developing a Realistic DDoS Evaluation Dataset (CICDDoS2019).* IEEE ICCST, 2019.
4. García, S., et al. *An Empirical Comparison of Botnet Detection Methods (CTU-13).* Computers & Security, 2014.
5. Tavallaee, M., et al. *A Detailed Analysis of the KDD Cup 99 Data Set (NSL-KDD).* IEEE CISDA, 2009.
6. Chandola, V., Banerjee, A., Kumar, V. *Anomaly Detection: A Survey.* ACM Computing Surveys, 2009.
