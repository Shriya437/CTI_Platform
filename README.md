# 🛡️ Cyber Threat Intelligence & Attack Prevention Platform

A real-time cybersecurity simulation platform that detects, analyzes, and visualizes potential cyber threats using efficient data structures and algorithms.

---

## 🚀 Overview

This project simulates how modern Security Operations Centers (SOC) monitor and respond to cyber threats. It provides a dynamic dashboard that allows users to:

* Detect phishing attempts
* Monitor suspicious login behavior
* Predict attack paths across a network
* Evaluate system-wide risk levels in real time

The system is designed to demonstrate both **practical cybersecurity concepts** and **efficient algorithmic problem-solving**.

---

## 🧠 Core Features

### 🔍 Phishing Detection

* Analyzes URLs for suspicious patterns
* Detects similarity with known malicious domains
* Provides step-by-step reasoning of detection

---

### 🔐 Suspicious Login Monitoring

* Tracks login attempts over time
* Detects brute-force attacks based on thresholds
* Automatically blocks malicious IPs

---

### 🌐 Network Attack Simulation

* Models system as a graph of interconnected nodes
* Predicts possible attack paths
* Calculates **blast radius** based on attack severity

---

### ⚠️ Risk Evaluation System

* Assigns severity to each detected threat
* Computes **cumulative system risk**
* Dynamically updates risk levels:

  * LOW
  * MODERATE
  * HIGH
  * CRITICAL

---

### 📊 Interactive Dashboard

* Multi-tab UI for different threat modules
* Real-time activity logs
* Dynamic updates based on user actions

---

## 🏗️ System Architecture

```text
User Action
   ↓
Frontend (HTML/CSS/JS)
   ↓
Java HTTP Server
   ↓
Threat Engine
   ├── Phishing Detection
   ├── Login Monitor
   ├── Attack Path Predictor
   └── Risk Evaluator
   ↓
Processed Data → UI Update
```

---

## ⚙️ Tech Stack

* **Backend:** Java (HttpServer)
* **Frontend:** HTML, CSS, JavaScript
* **Algorithms & DS:**

  * Trie (Phishing Detection)
  * Sliding Window + HashMap (Login Monitoring)
  * Graph + BFS/Dijkstra (Attack Path)
  * Priority Queue (Alert Prioritization)

---

## ▶️ How to Run

### 1. Navigate to project directory

```bash
cd CTIPlatform
```

---

### 2. Compile the project

```bash
javac -d bin src\models\*.java src\engine\*.java src\server\*.java src\Main.java
```

---

### 3. Run the server

```bash
java -cp bin Main
```

---

### 4. Open in browser

```
http://localhost:8080
```

---

## 🎯 Key Highlights

* Real-time system simulation (not static demo)
* Dynamic risk scoring based on cumulative threats
* Severity-based blast radius calculation
* Clean and modular architecture
* Fully interactive UI

---

## 📌 Future Improvements

* Advanced anomaly detection using ML models
* Real-time traffic simulation
* Enhanced visualization (network graphs)
* Persistent storage (database integration)

---

## 👤 Author

**Shriya Jaripatke**

* Designed and implemented the complete system architecture
* Developed backend logic, UI, and debugging pipeline
* Focused on building a scalable and explainable cybersecurity system

---

## ⭐ Final Note

This project demonstrates how fundamental data structures and algorithms can be applied to solve real-world cybersecurity problems in an efficient and scalable manner.
