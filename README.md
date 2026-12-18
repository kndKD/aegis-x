# AEGIS-X // Autonomous Zero-Trust AI SOC Platform

<div align="center">
  

  <h3>"THEY THOUGHT DOOMSDAY WAS INEVITABLE. THEY WERE WRONG."</h3>
  <p><b>THE AUTONOMOUS GUARDIAN IS WATCHING.</b></p>

  <p>
    <img src="./assets/aegis-x-banner.jpg" alt="AEGIS-X Doomsday Shield" width="100%" style="border-radius: 12px; border: 1px solid rgba(0, 230, 91, 0.2);" />


   <p align="center">
     <img src="https://img.shields.io/badge/Architecture-Split--Repo%20%7C%20Zero--Trust-00e65b?style=flat-square&logo=git&logoColor=black" alt="Split Repo Architecture" />
     <img src="https://img.shields.io/badge/Status-Live%20Console-00e65b?style=flat-square&logo=nextdotjs&logoColor=white" alt="Live Console" />
     <img src="https://img.shields.io/badge/Backend-FastAPI-00e65b?style=flat-square&logo=fastapi&logoColor=white" alt="FastAPI" />
     <img src="https://img.shields.io/badge/PQC-SHA3--512%20Fallback-00e65b?style=flat-square&logo=quantum& logoColor=white" alt="PQC" />
     <img src="https://img.shields.io/badge/License-Proprietary-red?style=flat-square" alt="Proprietary" />
  </p>
ary" />
  </p>
</div>

---

## ⚡ What is AEGIS-X?

**AEGIS-X** is an autonomous, post-quantum resilient Zero-Trust AI SOC (Security Operations Center) platform built to defend critical digital infrastructure from next-gen cyber threats, advanced persistent threats (APTs), and autonomous adversarial agents.

Inspired by frontier defense concepts, **AEGIS-X** operates as a continuous, self-healing cyber shield that detects, validates, analyzes, and evolves defense rules in real-time.

---

## 🛡️ Key Features & Defensive Pillars

### 1. Zero-Trust & Post-Quantum Cryptography (PQC)
- **Strict Authentication Window:** Token validation with a strict **51.25s OTP expiration** window.
- **Quantum-Resilient Fallback:** Hardened with `SHA3-512_FALLBACK` quantum cryptographic structures (`ML-KEM` & `ML-DSA` architecture).
- **Endpoint Telemetry Sensor:** Light-weight endpoint agent streaming tamper-evident process and network telemetry.

### 2. Live 3D Biometric Particle SOC Console (`:4000`)
- **Cyber-Biometric Aesthetic:** Dark Emerald Obsidian interface with interactive **3D HTML5 Canvas particle morphing** (Neural Core / Blob ➔ Beam ➔ Radar ➔ Shield).
- **Live Interactive Terminal (`aegis-x@soc>`)**: Run `help`, `health`, `rules`, `audit`, `pqc`, and `clear` commands right from the browser linked directly to the FastAPI Core.
- **Real-time Threat Intelligence:** Direct integration with the **CISA Known Exploited Vulnerabilities (KEV)** catalog.

### 3. Self-Evolving AI Brain (Controlled & Isolated Submodule)
- **AnalystAgent:** Contextual threat classification, severity tagging, and correlation against historical attack memory.
- **RuleEvolver:** Auto-generates, tests, and deploys detection rules (`evolved_rules.json`) directly aligned with **MITRE ATT&CK** tactics.
- **RedTeamLoop (Self-Play):** Continuous simulation loop validating that generated patches and rules withstand evasion tactics.
- **Tamper-Evident Audit Chain:** Chronological SHA-256 hash-chained immutable event logging (`aegis_audit.jsonl`).

---

## 🔒 Security Notice: Defensive Air-Gap Architecture

The **AEGIS-X** repository is strictly partitioned into a **Dual-Repository / Git Submodule architecture** to prevent adversarial exploitation of defensive AI logic:

```text
[ AEGIS-X Public Repo ] (This Repo)
├── dashboard/aegis-console/   --> Next.js 3D Particle Console
├── services/core-api/         --> Zero-Trust FastAPI Gateway & SOAR
├── services/edge-agent/       --> Endpoint Telemetry Sensor
├── rules/auto-generated/      --> Evaluated Detection Rules
└── services/ai-brain/         --> 🔒 Git Submodule (Private Repo: aegis-x-brain)
                                   (Self-Evolving AI Brain, RedTeamLoop, AnalystAgent)
