QSP Stage130 – Secure Re-key (Epoch-based Key Update)

## Overview
Stage130 introduces **automatic secure re-keying** to the QSP (Quantum Safe Protocol).

This stage implements:
- Epoch-based key management
- Automatic re-key triggering
- ACK-aware re-key synchronization
- Safe transition between old and new keys
- Full compatibility with previous ACK/NACK reliability layer

With Stage130, QSP reaches a **long-session secure communication level**, similar to modern QUIC/TLS designs, but built on QKD-ready foundations.

---

## What’s New in Stage130

### 🔑 Epoch-based Key Management
- Each encryption key belongs to an `epoch`
- Messages are tagged with `(epoch, stream_id, seq)`
- Server and client can safely detect key mismatches

### 🔄 Automatic Re-key
- Re-key is triggered after a configurable message count
- Client sends a REKEY request
- Server applies new key and increments epoch
- ACK confirms successful key transition

### 📦 Safe In-flight Handling
- Old epoch messages are still accepted during transition
- No message loss during re-key
- Prevents desynchronization attacks

---

## Architecture

Client
├─ Handshake
├─ TEXT (epoch=1)
├─ ACK
├─ REKEY request
├─ TEXT (epoch=2)
└─ ACK

Server
├─ Handshake
├─ Decrypt epoch=1
├─ Apply re-key
├─ Switch to epoch=2
└─ Continue secure delivery

yaml
コードをコピーする

---

## How to Run

### 1. Start Server
```bash
cd stage130
python3 run_server130.py
2. Run Client
bash
コードをコピーする
python3 run_client130.py
3. Benchmark Test
bash
コードをコピーする
python3 run_bench130_text.py
4. Fuzz Test (Attack Simulation)
bash
コードをコピーする
python3 run_fuzz130.py
Expected behavior:

Invalid frames are rejected

Sessions are closed safely

Server never crashes

Security Evaluation
Item	Result
Reliable Delivery	✅
ACK/NACK	✅
Re-key Safety	✅
Long-session Stability	✅
Fuzz Resistance	✅

Why Stage130 Matters
Stage130 enables:

Long-lived secure sessions

Future PQC × QKD hybrid designs

Production-grade protocol evolution

This is a critical milestone toward QSP-QuantumSafe v2.

License
MIT License

Copyright (c) 2025 Motohiro Suzuki