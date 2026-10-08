# REAA · Reverse Engineering Analysis Assistant

<div align="center">

```
  ██████╗ ███████╗ █████╗  █████╗ 
  ██╔══██╗██╔════╝██╔══██╗██╔══██╗
  ██████╔╝█████╗  ███████║███████║
  ██╔══██╗██╔══╝  ██╔══██║██╔══██║
  ██║  ██║███████╗██║  ██║██║  ██║
  ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝
  AI-Powered Reverse Engineering Platform
```

[![Platform](https://img.shields.io/badge/Platform-Windows%20Native%20%7C%20Docker-blue.svg)](https://github.com/Themehackers/REAA)
[![Python Version](https://img.shields.io/badge/Python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.14-blue.svg)](https://python.org)
[![Ghidra](https://img.shields.io/badge/Ghidra-12.0.4%20Headless-red.svg)](https://ghidra-sre.org/)
[![Radare2](https://img.shields.io/badge/Radare2-6.1.2-orange.svg)](https://rada.re/n/)
[![Active RE](https://img.shields.io/badge/Active%20RE-Frida%20%7C%20angr%20%7C%20pwndbg-purple.svg)](https://github.com/Themehackers/REAA)
[![UI](https://img.shields.io/badge/WebUI-Liquid%20Glass%20HUD-06b6d4.svg)](http://127.0.0.1:5000)
[![License](https://img.shields.io/badge/License-Apache%202.0-green.svg)](LICENSE)

**An intelligent binary analysis and malware research workstation combining Ghidra 12, Radare2, Active Dynamic Sandboxing, Multi-Agent AI Orchestration, and Local LLMs.**

[Architecture](#architecture) • [Features](#key-features) • [Quick Start](#quick-start) • [Active RE](#active-reverse-engineering) • [WebUI & CLI](#interfaces) • [API Reference](#api-reference) • [Configuration](#configuration)

</div>

---

> [!IMPORTANT]
> **Platform & Deployment Architecture:** REAA is engineered primarily for **Windows-native** environments with **local AI execution**. Local GPU acceleration handles LM Studio (`google/gemma-4-e4b` / `mradermacher/llm4decompile-9b-v2-GGUF`) directly on the host for maximum throughput and zero cloud data leaks, while isolated Docker sandboxes run the headless Ghidra engine, Celery task workers, and dynamic instrumentation agents.

---

## Overview

REAA streamlines binary analysis from initial static ingestion to deep dynamic execution and automated vulnerability assessment:

- **Static Decomposition**: Automated function extraction, cross-referencing (XRefs), control flow recovery, and headless decompilation using Ghidra 12.0.4 and PyGhidra.
- **Neural Pseudocode Refinement**: Post-processes Ghidra's raw decompilation output with `llm4decompile` models to reconstruct readable variable names, function signatures, and high-level control constructs with up to 64.9% re-executability.
- **Active Reverse Engineering (Dynamic)**: Executes unknown or malicious binaries in an isolated sandbox with automated Frida API hooking, angr symbolic constraint solving, pwndbg heap state tracking, and Wireshark network capture.
- **Autonomous Multi-Agent System**: Orchestrates specialized AI agents (GhidraAssistant, SecurityAgent, OrchestratorAgent, ReportAgent) that converse, cross-examine disassembly, and generate forensic reports with human-in-the-loop approval.
- **RAG Knowledge Base**: Indexes past binary analyses and behavioral signatures into a local ChromaDB vector store, enabling semantic queries and similarity clustering across malware families.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│                        Windows Native (Host GPU)                        │
│   ┌───────────────────────────┐       ┌─────────────────────────────┐   │
│   │   LM Studio (Local LLM)   │       │   LM Studio (Decompiler)    │   │
│   │    google/gemma-4-e4b     │       │ llm4decompile-9b-v2-GGUF    │   │
│   │   (VRAM ~4.97GB, CUDA)    │       │  (OpenAI API / Port 1234)   │   │
│   └─────────────┬─────────────┘       └──────────────┬──────────────┘   │
└─────────────────┼────────────────────────────────────┼──────────────────┘
                  │ http://localhost:1234/v1           │ http://localhost:1234/v1
                  ▼                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                     REAA Application Infrastructure                     │
│   ┌───────────────────────────┐       ┌─────────────────────────────┐   │
│   │   Liquid Glass WebUI      │──────▶│      Ghidra REST API        │   │
│   │    (Flask + SocketIO)     │       │     (FastAPI Headless)      │   │
│   │   Auth, Jobs, Chat, Hub   │       │   PyGhidra 12 Decompiler    │   │
│   └─────────────┬─────────────┘       └──────────────┬──────────────┘   │
│                 │                                    │                  │
│                 │ Redis Broker                       │ Disassembly Jobs │
│                 ▼                                    ▼                  │
│   ┌───────────────────────────┐       ┌─────────────────────────────┐   │
│   │     Redis / Celery        │       │       Radare2 Bridge        │   │
│   │      Task Worker          │       │      (CLI / Analysis)       │   │
│   └─────────────┬─────────────┘       └─────────────────────────────┘   │
└─────────────────┼───────────────────────────────────────────────────────┘
                  │
                  ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                       Active RE Sandbox (Docker)                        │
│   ┌───────────────────┐   ┌───────────────────┐   ┌─────────────────┐   │
│   │       Frida       │   │       angr        │   │     pwndbg      │   │
│   │  API Interception │   │ Symbolic Paths    │   │ Enhanced Debug  │   │
│   └───────────────────┘   └───────────────────┘   └─────────────────┘   │
│   ┌───────────────────┐   ┌───────────────────┐   ┌─────────────────┐   │
│   │    Wireshark      │   │      Procmon      │   │    ChromaDB     │   │
│   │  Network Sniffer  │   │ Process / Registry│   │   Vector RAG    │   │
│   └───────────────────┘   └───────────────────┘   └─────────────────┘   │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## Key Features

### 1. Static Analysis Engine
- **Headless Ghidra 12.0.4**: FlatDecompilerAPI-driven headless pipeline with automated project management.
- **Call Graph & Control Flow**: Interactive call tree graph visualization powered by Cytoscape.js.
- **Memory Section Mapping**: Visual breakdown of PE/ELF/Mach-O sections (`.text`, `.data`, `.rdata`, `.rsrc`) with RWX permission flags and entropy graphs.
- **Artifact Extraction**: Outputs structured `functions.json`, `xrefs.json`, `imports.json`, `strings.json`, and `coverage.json`.

### 2. Neural Decompilation & Refinement
- **llm4decompile Integration**: Upgrades standard C pseudocode into idiomatic, human-readable code.
- **Accuracy Benchmarks**:

| Model | Weights | Re-executability | Minimum VRAM | Recommended GPU |
|:------|:-------:|:----------------:|:------------:|:----------------|
| **llm4decompile-1.3b-v2** | 1.3B | 46.0% | 4 GB | RTX 2060 / 3060 |
| **llm4decompile-6.7b-v2** | 6.7B | 52.7% | 8 GB | RTX 3070 / 4070 |
| **llm4decompile-9b-v2** | 9.0B | 64.9% | 12 GB | RTX 3080 / 4080 |
| **llm4decompile-22b-v2** | 22B | 63.6% | 24 GB | RTX 3090 / 4090 / A5000 |

### 3. Active Dynamic Reverse Engineering
- **Frida Runtime Instrumentation**: Hooks native Windows and Linux APIs (filesystem, registry, network sockets, process spawning, crypto libraries).
- **angr Symbolic Execution**: Solves constraint equations to find input triggers reaching designated code branches or avoiding crash handlers.
- **pwndbg GDB Bridge**: Automates heap chunk inspection, register state analysis, and stack visualization.
- **Network & Process Telemetry**: Simultaneous packet capture (`.pcap`) and system call logging.

### 4. Multi-Agent AI System & RAG
- **Autonomous Collaboration**: Orchestrator agent delegates research goals to sub-agents, aggregates findings, and validates hypotheses.
- **Model Context Protocol (MCP)**: Implements MCP servers for bidirectional tool usage between LLMs and reversing backends.
- **ChromaDB Vector Retrieval**: Fast similarity search over previous malware samples and function signatures using `sentence-transformers/all-MiniLM-L6-v2`.

---

## Quick Start

### Option A: Automated One-Click Setup (Recommended for Windows)

Clone the repository and launch the setup orchestrator:

```powershell
# 1. Clone repository
git clone https://github.com/Themehackers/REAA
cd REAA

# 2. Initialize virtual environment
python -m venv .venv
.venv\Scripts\activate

# 3. Run automated installer
python setup.py
```

The setup script automatically validates Python dependencies, checks Visual C++ Build Tools, sets up CUDA PyTorch, configures `.env`, and starts containerized services.

### Option B: Manual Setup

1. **Configure Environment Variables**:
   ```powershell
   copy .env.example .env
   ```

2. **Launch Local AI Models (LM Studio on Windows Host)**:
   ```powershell
   # Start LM Studio Local Server (Port 1234)
   lms server start --cors --port 1234

   # Load primary model into GPU memory
   lms load google/gemma-4-e4b --gpu max

   # Verify loaded models
   lms ps
   ```

3. **Install Dependencies**:
   ```powershell
   python -m venv .venv
   .venv\Scripts\activate
   pip install -r requirements.txt

   # Install PyTorch with CUDA 12.6 support (for GPU acceleration)
   pip install torch torchvision torchaudio --index-url https://download.pytorch.org/whl/cu126
   ```

4. **Start Docker Services**:
   ```bash
   docker-compose up -d --build
   ```

5. **Launch the WebUI**:
   ```powershell
   python webui/app.py
   # Or using npm:
   npm start
   ```

6. Open your browser and navigate to **`http://127.0.0.1:5000`**.

> [!TIP]
> **GPU Requirement Notice:** For an NVIDIA RTX 2060 (6GB VRAM), `google/gemma-4-e4b` utilizes ~4.97 GiB of VRAM with full GPU offload, while `mradermacher/llm4decompile-9b-v2-GGUF` is loaded on demand for high-fidelity C decompilation via LM Studio's OpenAI-compatible endpoint. For CPU systems, GGUF inference runs automatically via CPU fallback.

---

## Interfaces

### 1. Modern WebUI Workstation
The WebUI is built with a custom **Liquid Glass HUD** aesthetic:
- **Authentication Gateway**: Hardened JWT authentication with constant-time password verification and `HttpOnly` cookie protection.
- **Overview Dashboard**: File metadata, hash digests (MD5, SHA1, SHA256), entropy distribution, and binary header breakdown.
- **Call Graph & CFG**: Interactive Cytoscape graph canvas for tracing function invocation paths and xref targets.
- **Memory Section Visualizer**: Visual section distribution with flags (`PAGE_EXECUTE_READ`, `PAGE_READWRITE`).
- **Interactive Disassembly & Hex Terminal**: Embedded mono terminal with synchronized pseudocode panes.
- **Active RE Control Room**: Strategy planner, Frida script manager, and live process monitor with telemetry charts.

### 2. Command Line Interface (CLI)

REAA includes a full-featured terminal CLI for scriptable headless workflows:

```powershell
# Authenticate CLI session
reaa auth login --username admin --password yourpassword

# Query system health and models
reaa status

# Upload binary for analysis
reaa analysis upload ./malware_sample.exe

# Check job status and fetch report
reaa analysis status <job-id>
reaa security report <job-id>

# Run Active RE plan and execution
reaa active-re plan ./sample.exe --goal "Find C2 communication and encryption keys"
reaa active-re execute <job-id> ./sample.exe
reaa active-re monitor <job-id> --duration 45
```

---

## Active Reverse Engineering Workflow

```
┌─────────────────┐       ┌─────────────────┐       ┌─────────────────┐
│ 1. Plan Strategy │──────▶│ 2. Instrumentation│──────▶│ 3. Deep Analysis│
│  AI determines   │       │ Frida hooks API │       │ angr symbolic   │
│  execution goals │       │ & records memory│       │ constraint solve│
└─────────────────┘       └─────────────────┘       └─────────────────┘
                                                             │
                                                             ▼
┌─────────────────┐       ┌─────────────────┐       ┌─────────────────┐
│  6. Final Report │◀──────│ 5. Human Review │◀──────│  4. Memory Debug│
│ Comprehensive    │       │ Approves actions│       │ pwndbg inspects │
│ threat verdict   │       │ before exploit  │       │ heap structures │
└─────────────────┘       └─────────────────┘       └─────────────────┘
```

1. **Plan Generation (`/active-re/plan`)**: AI analyzes the static imports and strings to produce a tailored dynamic monitoring plan.
2. **Frida Instrumentation (`/active-re/execute`)**: Executes the sample inside the Docker container, logging sensitive API calls (`CreateProcessW`, `VirtualAllocEx`, `WSAConnect`).
3. **Symbolic Exploration**: angr traces code branches to find input vectors satisfying hardcoded checksums or unpacking routines.
4. **pwndbg Live Debugging**: Traverses heap allocations to inspect decrypted payload buffers in memory.
5. **Orchestrator Review (`/active-re/orchestrator`)**: Analyst approves or modifies next-turn exploration directives.
6. **Report Synthesis**: Generates an integrated JSON/Markdown forensic report with MITRE ATT&CK mappings.

---

## API Reference

### Authentication Endpoints

| Method | Endpoint | Description | Auth Required |
|:-------|:---------|:------------|:-------------:|
| `POST` | `/api/auth/register` | Register a new analyst account (Rate limited) | No |
| `POST` | `/api/auth/login` | Authenticate user, receive JWT & secure cookie | No |
| `POST` | `/api/auth/logout` | Revoke session and clear cookies | Yes |
| `GET`  | `/api/auth/me` | Fetch authenticated user profile | Yes |

### Analysis & Artifact Endpoints

| Method | Endpoint | Description | Auth Required |
|:-------|:---------|:------------|:-------------:|
| `POST` | `/upload` | Upload binary for Ghidra decomposition | No |
| `GET`  | `/jobs` | List active and completed analysis jobs | No |
| `GET`  | `/status/<job_id>` | Query real-time job processing progress | No |
| `GET`  | `/api/jobs/<job_id>/functions` | Retrieve decompiled function listing | No |
| `GET`  | `/api/jobs/<job_id>/xrefs` | Retrieve cross-reference map | No |
| `GET`  | `/api/jobs/<job_id>/pseudocode/<filename>` | Retrieve decompiled C pseudocode | No |
| `POST` | `/api/jobs/<job_id>/refine` | Trigger neural refinement using llm4decompile | No |

### AI Assistant & Active RE Endpoints

| Method | Endpoint | Description | Auth Required |
|:-------|:---------|:------------|:-------------:|
| `POST` | `/chat` | SSE stream for GhidraAssistant AI dialogue | No |
| `POST` | `/api/security/analyze` | Request automated vulnerability triage | No |
| `POST` | `/api/active-re/plan` | Generate dynamic execution strategy | No |
| `POST` | `/api/active-re/execute` | Execute binary under Frida sandbox | No |
| `GET`  | `/api/active-re/monitor/<job_id>` | Stream process monitoring telemetry | No |
| `POST` | `/api/orchestrator/task` | Submit orchestrated multi-agent mission | Yes |

---

## Configuration

All system parameters are configurable via `.env`:

```ini
# LLM / LM Studio Configuration
API_BASE=http://localhost:1234/v1
API_KEY=lm-studio
MODEL_NAME=google/gemma-4-e4b
LMSTUDIO_MAX_TOKENS=4096
LMSTUDIO_TEMPERATURE=0.7

# Neural Decompiler Configuration (LM Studio GGUF)
LLM4DECOMPILE_MODEL_PATH=mradermacher/llm4decompile-9b-v2-GGUF
LLM4DECOMPILE_BACKEND=lmstudio
LLM4DECOMPILE_API_BASE=http://localhost:1234/v1
LLM4DECOMPILE_DEVICE=auto
LLM4DECOMPILE_MAX_NEW_TOKENS=2048
LLM4DECOMPILE_TEMPERATURE=0.2

# Ghidra & Backend Services
GHIDRA_API_BASE=http://127.0.0.1:8000
REDIS_URL=redis://localhost:6379/0
CELERY_BROKER_URL=redis://localhost:6379/0

# Security & Session
JWT_SECRET_KEY=generate_with_openssl_rand_base64_32
SESSION_COOKIE_SECURE=False
DATABASE_URL=sqlite:///ai_re.db

# Active RE Sandbox
ACTIVE_RE_ENABLED=true
ACTIVE_RE_SANDBOX_IMAGE=reaa/active-re-linux:latest
ACTIVE_RE_TIMEOUT=300
ACTIVE_RE_MAX_MEMORY=2GB

# Vector Store / RAG
VECTOR_DB_TYPE=chromadb
VECTOR_DB_PATH=./data/vector_db
EMBEDDING_MODEL=sentence-transformers/all-MiniLM-L6-v2
```

---

> [!WARNING]
> **Safety Notice:** Always execute untrusted or live malware samples within dedicated isolated sandbox environments or virtual machines. When using Active RE dynamic instrumentation, verify that `ACTIVE_RE_NETWORK_ISOLATED=true` is set in production to prevent unintended network propagation.
