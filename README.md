# EDRBench

### Experimental Benchmarking Framework for Endpoint Detection and Response Systems

![Cybersecurity](https://img.shields.io/badge/Domain-Cybersecurity-20232A?style=flat-square)
![Python](https://img.shields.io/badge/Python-20232A?style=flat-square&logo=python)
![Wazuh](https://img.shields.io/badge/Wazuh-20232A?style=flat-square)
![VMware](https://img.shields.io/badge/VMware-20232A?style=flat-square)
![Research](https://img.shields.io/badge/Project-Academic%20Research-20232A?style=flat-square)

## Overview

EDRBench is an experimental benchmarking framework developed as part of my Master's thesis in Computer Engineering, specializing in Cybersecurity, at the University of Salerno.

The project investigates the evaluation of Endpoint Detection and Response (EDR) systems against advanced evasion techniques within controlled and isolated research environments.

The initial implementation focuses on Wazuh and the assessment of endpoint detection capabilities.

## Research Objectives

- Design a modular framework for experimental security benchmarking.
- Support structured and reproducible security experiments.
- Evaluate endpoint detection and monitoring capabilities.
- Collect and correlate security telemetry.
- Distinguish detection, prevention, and experimental validity.
- Support quantitative analysis through defined evaluation metrics.

## System Architecture

The research framework is based on a virtualized laboratory environment, comprising:

- A host system for experiment coordination.
- A Windows virtual machine acting as the monitored endpoint.
- An Ubuntu virtual machine hosting Wazuh services.
- A Python-based experimental orchestration framework.
- Components for telemetry collection and result analysis.

## Experimental Methodology

The research methodology emphasizes controlled experimental conditions, traceability, evidence collection, and consistent evaluation criteria.

A central methodological principle is that the absence of an alert does not, by itself, demonstrate successful evasion.

Experimental outcomes must be interpreted in relation to execution validity, available telemetry, detection evidence, and infrastructure reliability.

## Technical Areas

- Endpoint Security
- Detection Engineering
- Security Research
- Experimental Benchmarking
- Security Telemetry Analysis
- System Automation
- Virtualization
- Reproducible Experimentation

## Technologies

| Area | Technologies |
| --- | --- |
| Programming and scripting | Python, PowerShell, C/C++ |
| Operating systems | Windows, Linux, Ubuntu |
| Security monitoring | Wazuh |
| Virtualization | VMware |
| Version control | Git, GitHub |

## Academic Context

**Degree:** MSc in Computer Engineering - Cybersecurity

**University:** University of Salerno, Italy

**Year:** 2026

**Author:** Arianna De Risi

## Repository Scope

This repository is being prepared as a technical portfolio presentation of the academic research project.

The original research release, operational evasion implementations, raw experimental evidence, and private laboratory configurations are not included.

This portfolio does not constitute a complete executable distribution or an independently validated reproduction package.

Further documentation and selected materials will be considered for inclusion following privacy, security, and publication authorization reviews.

## Contact

[LinkedIn - Arianna De Risi](https://www.linkedin.com/in/arianna-de-risi/)

## Project Documentation

| Document | Description |
| --- | --- |
| [Architecture](architecture/README.md) | Conceptual system architecture |
| [Methodology](methodology/README.md) | Experimental design and evaluation principles |
| [Documentation](docs/README.md) | Project documentation index |

## Availability

This repository is a portfolio edition containing documentation and selected source modules from the original research framework.

The original academic framework and experimental artifacts
are maintained separately and are not distributed here.

## Selected Source Code

This portfolio includes selected original Python components
from the academic research framework.

| Component | Responsibility |
| --- | --- |
| `artifact_manifest.py` | SHA-256 artifact inventory and integrity verification |
| `models.py` | Structured data modeling and validation |
| `outcome_models.py` | Experimental outcome models |
| `run_types.py` | Experiment data types |
| `storage/run_store.py` | Metadata persistence and atomic file operations |

## Software Testing

The selected storage and artifact integrity test suites
passed 83 unit tests in a separate Linux environment
using Python 3.13 and Pydantic 2.

This verification applies only to the selected components,
not to the complete experimental framework.

See [Source Code Scope and Testing](docs/code-scope.md)
for dependencies, test instructions and limitations.

### Cross-Platform Verification

| Environment | Python | Tests Passed |
| --- | --- | --- |
| Linux | 3.13.5 | 83/83 |
| Windows | 3.13.3 | 83/83 |

Windows verification performed on December 2, 2026.

- Pydantic: 2.14.4
- Execution time: 1.676 seconds
- Result: PASS

These results apply exclusively to the selected storage
and artifact integrity unit tests.

## Research Results

| Research indicator | Value |
| --- | ---: |
| Documented experimental campaigns | 7 |
| Reported countable runs | 412 |
| Benign-control observations | 180 |
| Selected unit tests passed on Windows | 83/83 |
| Selected unit tests passed on Linux | 83/83 |

See [Experimental Results](results/README.md)
for the research summary and scientific limitations.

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
