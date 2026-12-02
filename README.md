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

This repository is a documentation-only portfolio edition.

The original academic framework and experimental artifacts
are maintained separately and are not distributed here.
