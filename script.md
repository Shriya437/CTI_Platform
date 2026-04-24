# Cyber Threat Intelligence Platform: Demo Narration Script

*Note: This script strictly reflects the actual backend logic and data structures implemented in the Java codebase.*

---

## 1. Login (0:00 - 0:30)

**(Action: Open the browser and enter "admin" and "password123" on the login screen. Click Login.)**

**Narration by Presenter:**
"Welcome to our Cyber Threat Intelligence Platform demo. We'll start by logging in natively as the system administrator using our test credentials. 

*Behind the scenes, our `AuthSystem` class handles this authentication using a `HashMap` for fast, O(1) credential lookups. Once verified, the session is tracked in a `HashSet`, providing a strict, session-enforced application state.*"

---

## 2. Dashboard - Initial State (0:30 - 1:00)

**(Action: Arrive at the Dashboard. Point to the Risk Level and Active Threats.)**

**Narration by Presenter:**
"Here we see the main operation dashboard in its initial state. The system is clean: our Risk Level evaluates to **LOW**, and we currently have zero active threats. 

*This data isn't hardcoded; it dynamically polls our `RiskEvaluator` engine through the `DashboardDataHandler` API. Since no malicious events have occurred yet, our global risk score is exactly zero, and our threat queue is empty.*"

---

## 3. Phishing Analysis (1:00 - 1:45)

**(Action: Navigate to the domain analyzer, enter a known bad domain like 'badsite.com', and click “Begin Analysis”.)**

**Narration by Presenter:**
"Let's look at what happens when a user attempts to visit a malicious domain. I'll enter a domain we want to analyze and initiate the process. The platform immediately flags this as a phishing site.

*Technically, our `PhishingDetector` achieves this using a **Trie** data structure. A Trie is an incredibly efficient tree-based structure that checks the URL character by character against a pre-loaded dictionary of known bad domains. When a match hits the end-of-domain flag in our Trie node, an `Alert` object is immediately generated with a severity score of 85 and dispatched to the risk evaluator.*"

---

## 4. Return to Dashboard (1:45 - 2:30)

**(Action: Navigate back to the Dashboard. Point out the updated Risk Level and incremented threat count.)**

**Narration by Presenter:**
"Returning to our dashboard, you'll see the platform's posture has updated in real-time. We have a new active threat, and our system Risk Level has automatically escalated from LOW to **MODERATE**.

*How is this calculated? Our system tracks risk continuously using a `RiskEvaluator` built on top of a `PriorityQueue`. The total risk score is a cumulative sum of all active alert severities. Since our phishing alert carries a severity of 85, it pushes the cumulative score past our threshold for 'moderate' alert status.*"

---

## 5. Login Monitor - Brute Force (2:30 - 3:15)

**(Action: Trigger the 'Simulate Failed Login' button rapidly 6 times to breach the threshold.)**

**Narration by Presenter:**
"Now, let's simulate an active brute-force attack against our network. I'm going to inject several failed login attempts from a generic IP address. Watch the login monitor counter. As we hit the 6th failed attempt... the system automatically triggers a block. 

*This defense relies on a Sliding Window algorithm in our `LoginMonitor`. Failed attempt timestamps are pushed into a `Queue` mapped to the attacker's IP address inside a `HashMap`. If the size of this queue exceeds 5 attempts within a rolling 5-minute time window, the platform confirms it as a brute-force attack. It immediately injects the IP into our 'Kill Switch' `HashSet`, permanently dropping any further packets from the attacker.*"

---

## 6. Return to Dashboard Again (3:15 - 3:45)

**(Action: Show the globally updated Dashboard. Point out the massive jump in Risk Level.)**

**Narration by Presenter:**
"Jumping back to the dashboard, the impact of the brute force is stark. Our Risk Level has shot up from MODERATE, directly bypassing HIGH, into **CRITICAL** status. 

*This is the power of our cumulative scoring logic. Adding the new Brute Force alert severity (95) and the Kill Switch activation alert (100) on top of the earlier phishing incident pushes our absolute system risk score to 280, aggressively breaching the 'High' and 'Critical' mathematical thresholds.*"

---

## 7. Network Impact Visualization (3:45 - 4:30)

**(Action: Scroll to or click on the Network Impact/Attack Path section. Point to the node traversal string and Blast Radius percentage.)**

**Narration by Presenter:**
"When a breach like this occurs, we need to know what's at risk. Here we show the exact forecasted attack path from the Internet directly to our core Database, alongside a Blast Radius metric.

*Our `AttackPathPredictor` models our entire network topology as a mathematical **Graph**, representing servers as nodes and connection efforts as weighted edges. The Blast Radius percentage you see here is generated dynamically using a Breadth-First Search (BFS) algorithm, limiting depth traversal based on the highest current threat severity. To determine the most likely step-by-step path the attacker will take, we execute Dijkstra's algorithm, tracking the lowest cumulative weight or 'effort' to breach our target database.*"

---

## 8. Risk & Alerts Panel (4:30 - 5:00)

**(Action: Point to the prioritized alert list on the dashboard, showing the Kill Switch alert above the Phishing alert.)**

**Narration by Presenter:**
"Finally, looking at our core Alerts Panel, you'll see all our events cleanly ordered, with the Kill Switch activation sitting right at the very top. 

*This isn't an arbitrary sort. Since our `RiskEvaluator` stores alerts in a `PriorityQueue`, they are inherently structured. The custom `Comparable` interface on our `Alert` model dictates that items are naturally ordered by absolute highest severity. This ensures that when our security analysts look at the screen, they are always looking at the most critical threat to the business first.*

Thank you, this concludes the demonstration."
