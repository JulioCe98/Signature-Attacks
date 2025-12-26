# ✍️ Off-Chain Signatures — Replay & Malleability Attacks (Solidity)

A minimal Solidity project created to demonstrate **off-chain signatures**, focusing on common security risks such as **replay attacks** and **signature malleability**.  
The goal of this project is **educational**: understanding how signatures work and how to protect smart contracts from common cryptographic exploits.

---

## 🎯 Project Purpose

- Learn how **off-chain signatures** are generated and verified on-chain.
- Understand how **replay attacks** can occur.
- Understand what **signature malleability** is and why it is dangerous.
- Demonstrate basic mitigation techniques.

---

## 🧠 Core Concepts Covered

| Concept | Description |
|-------|-------------|
| Off-chain Signatures | Messages signed off-chain and verified in Solidity using `ecrecover`. |
| Replay Attacks | Reusing a valid signature multiple times to perform repeated actions. |
| Signature Malleability | Multiple valid signatures for the same message hash (`s` value issue). |
| Nonce Usage | Prevents reuse of old signatures. |
| Hash Domain Separation | Ensures signatures are valid only for a specific context. |

---

## 🔐 Security Mechanisms Implemented

| Protection | Purpose |
|----------|---------|
| Nonce per user | Prevents replay attacks by making each signature unique. |
| Signature consumption | Marks signatures as used after execution. |
| `s`-value validation | Prevents signature malleability exploits. |
| `v` validation | Ensures correct recovery parameter. |

---

## 🧪 Attack Scenarios Demonstrated

| Scenario | Description |
|--------|-------------|
| Replay Attack | Shows how the same signature can be reused if nonces are not enforced. |
| Malleability Attack | Demonstrates how modified `(v, s)` values can still recover the same signer. |
| Secure Flow | Shows how proper checks fully mitigate both attacks. |

---

## 🧩 High-Level Flow

1. User signs a message **off-chain**.
2. Smart contract verifies the signature on-chain.
3. Contract checks:
   - Nonce validity  
   - Signature uniqueness  
   - `s` and `v` constraints  
4. Action executes **only once**.
5. Signature becomes invalid for future use.

---

## 🚀 Why This Matters

Off-chain signatures are widely used in:
- Meta-transactions
- Permit approvals
- Gasless interactions
- Order books
- DAO voting

Understanding these attacks is **critical** for building secure smart contracts.

---

## ✨ Author

Created by **Julio**, as a learning project focused on smart contract security, cryptography fundamentals, and off-chain/on-chain interaction patterns in Solidity.

