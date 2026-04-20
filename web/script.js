const API_URL = "http://localhost:8080/api";

// --- Tab Management ---
function switchTab(tabId) {
    document.querySelectorAll('.nav-links li').forEach(el => el.classList.remove('active'));
    document.querySelectorAll('.pane').forEach(el => el.classList.remove('active-pane'));
    
    document.getElementById(`tab-${tabId}`).classList.add('active');
    document.getElementById(`pane-${tabId}`).classList.add('active-pane');
}

// --- Activity Log ---
function logEvent(message, type = "info") {
    const list = document.getElementById("activity-log");
    const li = document.createElement("li");
    const time = new Date().toLocaleTimeString();
    
    let css = "";
    if (type === "warn") css = "log-warn";
    else if (type === "error") css = "log-err";

    li.innerHTML = `<span class="ts">[${time}]</span><span class="${css}">${message}</span>`;
    list.appendChild(li);
    list.parentElement.scrollTop = list.parentElement.scrollHeight; // Auto-scroll
}

// --- Authentication ---
async function authRequest(endpoint) {
    const user = document.getElementById("username").value;
    const pass = document.getElementById("password").value;
    const msg = document.getElementById("auth-msg");

    if (!user || !pass) return msg.innerText = "Please fill all fields.";

    try {
        const res = await fetch(`${API_URL}/${endpoint}`, {
            method: 'POST',
            body: `u=${user}&p=${pass}`,
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
        });
        if (res.ok) {
            document.getElementById("auth-screen").style.display = "none";
            document.getElementById("app-container").style.display = "flex";
            document.getElementById("user-display").innerText = `User: ${user}`;
            logEvent(`Operator ${user} successfully authenticated.`);
            setInterval(pollSystemData, 1500);
            pollSystemData();
        } else {
            msg.innerText = "Authentication failed.";
        }
    } catch(e) {
        msg.innerText = "Server offline.";
    }
}
const login = () => authRequest('login');
const signup = () => authRequest('signup');
const logout = () => location.reload();

// --- Phishing Analysis (Step-by-step Process) ---
async function analyzeUrl() {
    const url = document.getElementById("url-input").value;
    if(!url) return;

    const box = document.getElementById("url-process-box");
    const steps = document.getElementById("url-steps");
    const verdict = document.getElementById("url-verdict");
    
    box.style.display = "block";
    steps.innerHTML = "";
    verdict.style.display = "none";

    logEvent(`Initiated domain analysis for: ${url}`, "info");

    const delays = [500, 1200, 1800];
    const msgs = [
        "Extracting base domain structural components...",
        "Evaluating sequence similarity against identified threat clusters...",
        "Validating heuristic patterns across character blocks..."
    ];

    msgs.forEach((m, idx) => {
        setTimeout(() => {
            steps.innerHTML += `<li>${m}</li>`;
        }, delays[idx]);
    });

    setTimeout(async () => {
        try {
            const res = await fetch(`${API_URL}/analyze_url`, {
                method: 'POST',
                body: `url=${encodeURIComponent(url)}&user=Operator`,
                headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
            });
            const data = await res.json();
            
            verdict.style.display = "block";
            if(data.isPhishing) {
                verdict.className = "verdict-banner bg-red";
                verdict.innerText = "VERDICT: Malicious pattern identified. Domain flagged.";
                steps.innerHTML += `<li>Matching pattern confirmed found in system records.</li>`;
                logEvent(`Phishing confirmation on: ${url}`, "error");
            } else {
                verdict.className = "verdict-banner bg-green";
                verdict.innerText = "VERDICT: No known suspicious structures found.";
                steps.innerHTML += `<li>String check passed clean.</li>`;
            }
            pollSystemData();
        } catch(e) {}
    }, 2500);
}

// --- Login Simulation ---
async function simulateLoginFail() {
    const ip = document.getElementById("ip-input").value || "10.0.0.42";
    logEvent(`Simulated anomalous ingress payload from IP: ${ip}`, "warn");
    
    await fetch(`${API_URL}/simulate_login`, {
        method: 'POST',
        body: `ip=${ip}`,
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
    });
    pollSystemData();
}

// --- Simulations / System ---
async function resetSystem() {
    await fetch(`${API_URL}/reset`, { method: 'POST' });
    logEvent("System metrics and queues purged. State reset.", "info");
    pollSystemData();
}

async function simulateScenario() {
    logEvent("Executing comprehensive attack scenario...", "error");
    await fetch(`${API_URL}/simulate_scenario`, { method: 'POST' });
    pollSystemData();
}

// --- Data Polling & Visualization ---
async function pollSystemData() {
    const ip = document.getElementById("ip-input").value || "10.0.0.42";
    try {
        const res = await fetch(`${API_URL}/dashboard_data?ip=${ip}`);
        const data = await res.json();

        // Dashboard Metrics
        document.getElementById("metric-alerts").innerText = data.totalAlerts;
        document.getElementById("metric-blocked").innerText = data.blockedIps.length;
        
        const riskEl = document.getElementById("metric-risk");
        riskEl.innerText = data.riskLevel;
        riskEl.className = data.riskLevel === 'CRITICAL' ? 'text-red' : (data.riskLevel === 'HIGH' ? 'text-yellow' : 'text-green');

        // Login Pane (Sliding Window Viz)
        const count = data.loginCount;
        document.getElementById("login-count").innerText = count;
        document.getElementById("login-progress").style.width = Math.min((count / 5) * 100, 100) + "%";
        
        const statusTxt = document.getElementById("login-status-text");
        if(data.isBlocked) {
            statusTxt.innerHTML = "<span class='text-red'><strong>ACTION TAKEN:</strong> Threshold exceeded. Automated Kill Switch activated. Traffic null-routed.</span>";
        } else if (count > 0) {
            statusTxt.innerHTML = "<span class='text-yellow'>Caution: Repeated events detected in localized temporal window. Monitoring closely.</span>";
        } else {
            statusTxt.innerHTML = "<span class='text-muted'>System nominal. Awaiting activity...</span>";
        }

        // Network Graph Path
        const pathEl = document.getElementById("network-path");
        if(data.attackPath && data.attackPath.length > 0) {
            let htmlStr = "";
            data.attackPath.forEach((node, idx) => {
                let isLast = idx === data.attackPath.length - 1;
                htmlStr += `<span class="node ${isLast ? 'node-critical' : ''}">${node}</span>`;
                if(!isLast) htmlStr += `<span class="arrow">➔</span>`;
            });
            pathEl.innerHTML = htmlStr;
        }

        // Risk Panel Queue
        const tbody = document.getElementById("risk-table-body");
        tbody.innerHTML = "";
        if(data.alerts.length === 0) {
            tbody.innerHTML = "<tr><td colspan='4' class='text-center text-muted'>Safety queue empty.</td></tr>";
        } else {
            data.alerts.forEach(a => {
                let css = a.level.toLowerCase();
                let reasoning = "";
                if(a.message.includes("Brute force") || a.message.includes("KILL SWITCH")) reasoning = "Anomaly crossed chronological safety parameter boundary.";
                else if(a.message.includes("phishing")) reasoning = "Similarity index against active threat database confirmed.";
                
                tbody.innerHTML += `<tr>
                    <td class="text-${css == 'critical'?'red':(css=='high'?'yellow':'blue')} text-center"><strong>${a.severity}</strong></td>
                    <td><span class="badge bg-${css == 'critical'?'red':'green'}">${a.level}</span></td>
                    <td>${a.message}</td>
                    <td class="text-muted"><small>${reasoning}</small></td>
                </tr>`;
            });
        }
    } catch(e) {}
}
