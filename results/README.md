# Experimental Results

## Campaign Overview

The original academic research includes seven documented
experimental campaigns.

| Campaign category | Countable runs |
| --- | ---: |
| Benign controls | 180 |
| Non-evasive baseline | 40 |
| Evasion research campaigns | 120 |
| Tuned configuration campaigns | 72 |
| **Total** | **412** |

These figures represent the sum of countable runs
reported in the original campaign summaries.

## Experimental Scale

```mermaid
pie showData
    title Countable Experimental Runs
    "Benign controls" : 180
    "Baseline" : 40
    "Evasion research" : 120
    "Tuned campaigns" : 72
```

## Baseline Evaluation

The non-evasive baseline campaign reports 40 qualifying
Wazuh workload detections across 40 countable runs.

This result concerns workload detection and must not
be interpreted as detection of memory evasion techniques
or generalized EDR effectiveness.

## Benign Controls

The benign-control campaign contains 180 evaluable
memory-scanner observations.

The original research distinguishes memory-scanner
observations from endpoint monitoring alerts.
These measurements are not interchangeable.

## Scientific Limitations

- Countable runs are distinguished from excluded attempts.
- Negative scanner observations do not independently
  establish successful evasion.
- Time-to-detect requires additional validation.
- Memory evasion success rates were not certified.
- System overhead was not measured.
- Cross-campaign comparisons require methodological care.
- The full academic framework has not been independently
  revalidated as part of this portfolio.

## Source

Original EDRBench F13 academic campaign summaries.

Only selected aggregate research findings are presented.
Raw experimental evidence and laboratory configurations
are not distributed in this repository.

## Workload Detection vs. Memory Observations

EDRBench distinguishes two separate observation layers.

### Workload Layer - Wazuh

Wazuh qualifying alerts concern the Windows Service workload
associated with MITRE ATT&CK T1543.003.

The UNTUNED T1 baseline reports 40 qualifying workload
detections across 40 countable runs (100%).

T1 is a non-evasive baseline.

Qualifying Wazuh alerts in subsequent research campaigns
must not be interpreted as direct detection of memory
obfuscation or evasion techniques.

### Memory Layer - PE-sieve and Moneta

PE-sieve and Moneta provide separate memory observations.

Their POSITIVE and NEGATIVE verdicts must be interpreted
according to their respective observation scopes and
experimental conditions.

A NEGATIVE verdict alone does not establish successful
evasion of an EDR system.

### Scientific Boundaries

- Workload Detection Rate and Memory Positive Observation
  Rate describe different phenomena.
- Wazuh false-positive rate was not measured by T0-M.
- Memory evasion success rates were not certified.
- Time-to-detect was not definitively validated.
- System overhead was not measured.
- Software unit tests do not validate EDR detection efficacy.
