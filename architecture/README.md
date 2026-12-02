# System Architecture

EDRBench was designed around an isolated virtualized research environment for the experimental evaluation of endpoint security systems.

## Conceptual Architecture

```mermaid
flowchart TD
    H["Physical Host - EDRBench Framework"]
    subgraph LAB["Isolated Virtualized Environment"]
        W["Windows Target VM - Wazuh Agent"]
        U["Ubuntu VM - Wazuh Services"]
        W -->|Security Telemetry| U
    end
    H --- W
    H --- U
```

## Main Components

| Component | Purpose |
| --- | --- |
| Physical Host | Experiment coordination and analysis |
| Python Framework | Experimental orchestration |
| Windows Target VM | Monitored endpoint |
| Ubuntu VM | Security monitoring services |
| Wazuh | Endpoint telemetry and detection evaluation |
| VMware | Virtualized research environment |

## Architectural Principles

- Separation between the coordination host and monitored endpoint.
- Isolation of the experimental environment.
- Structured evidence collection.
- Traceability of experimental outcomes.
- Separation between security outcomes and infrastructure failures.

## Scope

This document provides a conceptual overview of the research architecture. Private configurations and operational implementation details are not distributed.