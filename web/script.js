const API_URL = "http://localhost:8080/api";
let currentUser = null;
let pollTimer = null;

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
    // Auto-scroll logic:
    const container = document.querySelector('.terminal-log');
    if(container) container.scrollTop = container.scrollHeight;
}

// --- Authentication ---
async function authRequest(endpoint) {
    const user = document.getElementById("username").value.trim();
    const pass = document.getElementById("password").value;
    const msg = document.getElementById("auth-msg");

    if (!user || !pass) {
        msg.innerText = "Please fill all fields.";
        return;
    }

    try {
        const res = await fetch(`${API_URL}/${endpoint}`, {
            method: 'POST',
            body: `username=${encodeURIComponent(user)}&password=${encodeURIComponent(pass)}`,
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
        });
        
        if (res.ok) {
            currentUser = user;
            document.getElementById("auth-screen").style.display = "none";
            document.getElementById("app-container").style.display = "flex";
            document.getElementById("user-display").innerText = `User: ${user}`;
            logEvent(`Operator ${user} connected. Session initialized.`, "info");
            
            // Initial poll and set interval
            await pollSystemData();
            pollTimer = setInterval(pollSystemData, 2000);
        } else {
            const data = await res.json();
            msg.innerText = data.error || data.message || "Authentication failed.";
        }
    } catch(e) {
        msg.innerText = "Server offline or unreachable.";
    }
}
const login = () => authRequest('login');
const signup = () => authRequest('signup');
const logout = () => {
    currentUser = null;
    clearInterval(pollTimer);
    location.reload();
};

// --- Phishing Analysis (Step-by-step Process) ---
async function analyzeUrl() {
    const url = document.getElementById("url-input").value;
    if(!url || !currentUser) return;

    const btn = document.getElementById("btn-analyze");
    btn.disabled = true;

    const box = document.getElementById("url-process-box");
    const steps = document.getElementById("url-steps");
    const verdict = document.getElementById("url-verdict");
    
    box.style.display = "block";
    steps.innerHTML = "";
    verdict.style.display = "none";

    logEvent(`User requested analysis for domain: ${url}`, "info");

    const delays = [500, 1200, 1800];
    const msgs = [
        `Extracting domain elements...`,
        `Checking similarity against known malicious patterns...`,
        `Finalizing pattern evaluation...`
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
                body: `url=${encodeURIComponent(url)}&user=${encodeURIComponent(currentUser)}`,
                headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
            });
            const data = await res.json();
            
            verdict.style.display = "block";
            const sigsDiv = document.getElementById("url-signatures");
            
            if(data.isPhishing) {
                verdict.className = "verdict-banner bg-red";
                verdict.innerText = "VERDICT: Phishing threat detected. Match found in suspicious patterns.";
                logEvent(`SYSTEM: Phishing threat confirmed for ${url}. Exploit logged.`, "error");
                if (data.matchedSignatures && data.matchedSignatures.length > 0) {
                    sigsDiv.style.display = "block";
                    sigsDiv.className = "mt-10";
                    sigsDiv.style.color = "#ffeb3b";
                    sigsDiv.innerText = `Matched Signatures: ${data.matchedSignatures.join(", ")}`;
                } else {
                    sigsDiv.style.display = "none";
                }
            } else {
                verdict.className = "verdict-banner bg-green";
                verdict.innerText = "VERDICT: No known suspicious structures found. URL appears safe.";
                logEvent(`SYSTEM: Domain ${url} cleared. No threat found.`, "info");
                sigsDiv.style.display = "block";
                sigsDiv.className = "mt-10 text-green";
                sigsDiv.style.color = "";
                sigsDiv.innerText = "No suspicious patterns detected";
            }
            // Real-time synchronization
            await pollSystemData();
        } catch(e) {
            logEvent("SYSTEM ERROR: Analysis payload failed to reach server.", "error");
        } finally {
            btn.disabled = false;
        }
    }, 2000);
}

// --- Login Simulation ---
async function simulateLoginFail() {
    const ip = document.getElementById("ip-input").value || "10.0.0.42";
    const btn = document.getElementById("btn-inject");
    btn.disabled = true;
    
    logEvent(`User injected mock failed authentication from IP: ${ip}`, "warn");
    
    try {
        await fetch(`${API_URL}/simulate_login`, {
            method: 'POST',
            body: `ip=${encodeURIComponent(ip)}`,
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
        });
        
        await pollSystemData();
    } catch(e) {
        console.error(e);
    } finally {
        btn.disabled = false;
    }
}

// --- Simulations / System ---
async function resetSystem() {
    if(!currentUser) return;
    const btn = document.getElementById("btn-reset");
    btn.disabled = true;

    try {
        await fetch(`${API_URL}/reset`, { method: 'POST' });
        
        // Reset local UI manually as an instant acknowledgement
        document.getElementById("url-process-box").style.display = "none";
        document.getElementById("activity-log").innerHTML = "<li><span class='ts'>["+new Date().toLocaleTimeString()+"]</span><span class='log-info'>System matrices wiped and queues cleared.</span></li>";
        
        await pollSystemData();
    } catch(e) {} finally {
        btn.disabled = false;
    }
}

async function simulateScenario() {
    if(!currentUser) return;
    const btn = document.getElementById("btn-simulate");
    btn.disabled = true;
    
    logEvent(`User initiated comprehensive attack scenario macro.`, "error");
    
    try {
        await fetch(`${API_URL}/simulate_scenario`, { method: 'POST' });
        await pollSystemData();
    } catch(e) {} finally {
        btn.disabled = false;
    }
}

// --- Data Polling & UI Synchronization ---
// We keep a record of last topAlerts so we can log ONLY new alerts coming dynamically
let knownAlerts = [];

async function pollSystemData() {
    if(!currentUser) return;
    const ip = document.getElementById("ip-input").value || "10.0.0.42";
    
    try {
        // Enforce user token mapping for authentication logic
        const res = await fetch(`${API_URL}/dashboard_data?user=${encodeURIComponent(currentUser)}&ip=${encodeURIComponent(ip)}`);
        
        if (res.status === 401) {
            logout();
            return;
        }
        
        const data = await res.json();

        // 1. DASHBOARD METRICS:
        document.getElementById("metric-alerts").innerText = data.totalAlerts;
        document.getElementById("metric-blocked").innerText = data.blockedIps.length;
        
        const riskEl = document.getElementById("metric-risk");
        riskEl.innerText = data.riskLevel;
        riskEl.className = data.riskLevel === 'CRITICAL' ? 'text-red' : (data.riskLevel === 'HIGH' ? 'text-yellow' : 'text-green');
        
        if(data.riskBreakdown) {
             const rb = data.riskBreakdown;
             document.getElementById("metric-risk-breakdown").innerHTML = `Phishing: ${rb.phishing}<br>Login: ${rb.login}<br>Network: ${rb.network}`;
        } else {
             document.getElementById("metric-risk-breakdown").innerHTML = "System operating under normal conditions.";
        }

        // 2. ACTIVITY LOG (Track real backend events):
        if(data.alerts && data.alerts.length > 0) {
            data.alerts.forEach(newAlert => {
                // If we don't already have this exact message in our active known block:
                let exists = knownAlerts.find(a => a.message === newAlert.message);
                if(!exists) {
                    let type = newAlert.level === 'CRITICAL' ? 'error' : (newAlert.level === 'HIGH' ? 'warn' : 'info');
                    logEvent(`SYSTEM: Generated Threat Alert -> ${newAlert.message}`, type);
                }
            });
            knownAlerts = [...data.alerts];
        } else {
            knownAlerts = []; // Reset locally if system was reset
        }

        // 3. LOGIN MONITOR VISUALIZATION:
        const count = data.loginCount;
        const estCount = data.estimatedLoginCount || 0;
        document.getElementById("login-count").innerText = count;
        document.getElementById("login-progress").style.width = Math.min((count / 5) * 100, 100) + "%";
        
        const estTxt = document.getElementById("login-estimate-text");
        if (estCount > 5) {
            estTxt.style.display = "block";
            estTxt.innerHTML = `⚠️ This IP is generating unusually high traffic (Heavy Hitter detected via Count-Min Sketch: est. ${estCount} total attempts)`;
        } else {
            estTxt.style.display = "none";
        }
        
        const statusTxt = document.getElementById("login-status-text");
        if(data.isBlocked) {
            statusTxt.innerHTML = "<span class='text-red'><strong>ACTION TAKEN:</strong> Threshold exceeded. IP flagged as potentially malicious (fast security check). Automated IP restriction on network edge layer.</span>";
        } else if (count > 0) {
            statusTxt.innerHTML = "<span class='text-yellow'>Tracking recent failed attempts... actively evaluating thresholds.</span>";
        } else {
            statusTxt.innerHTML = "<span class='text-muted'>Monitoring recent login attempts... System nominal.</span>";
        }

        // 4. NETWORK GRAPH PATH:
        const pathEl = document.getElementById("network-path");
        const critNodesEl = document.getElementById("network-critical-nodes");
        if (data.totalAlerts > 0) {
            // Assume attack triggered if alerts exist
            document.getElementById("network-process-text").innerText = "Attack pattern detected. Simulating possible lateral expansion paths:";
            
            if(data.attackPath && data.attackPath.length > 0) {
                let htmlStr = "";
                data.attackPath.forEach((node, idx) => {
                    let isLast = idx === data.attackPath.length - 1;
                    htmlStr += `<span class="node ${isLast ? 'node-critical' : ''}">${node}</span>`;
                    if(!isLast) htmlStr += `<span class="arrow">➔</span>`;
                });
                pathEl.innerHTML = htmlStr;
                document.getElementById("network-blast-radius").innerText = data.blastRadius + "%";
            }
            if(data.criticalNodes && data.criticalNodes.length > 0) {
                critNodesEl.style.display = "block";
                critNodesEl.innerHTML = `<strong>⚠️ Critical vulnerability detected:</strong> Compromising <strong>${data.criticalNodes.join(" or ")}</strong> exposes major parts of the network.`;
            } else {
                critNodesEl.style.display = "none";
            }
        } else {
            pathEl.innerHTML = "";
            document.getElementById("network-blast-radius").innerText = "0%";
            document.getElementById("network-process-text").innerText = "No attack detected yet.";
            if(critNodesEl) critNodesEl.style.display = "none";
        }

        // 5. ALERTS RISK PANEL:
        const tbody = document.getElementById("risk-table-body");
        tbody.innerHTML = "";
        if(data.alerts.length === 0) {
            tbody.innerHTML = "<tr><td colspan='4' class='text-center text-muted'>Safety queue empty. No active threats.</td></tr>";
        } else {
            data.alerts.forEach(a => {
                let css = a.level.toLowerCase();
                let stepsHtml = "";
                if(a.explanationSteps && a.explanationSteps.length > 0) {
                    stepsHtml = "<small class='text-muted' style='display:block; margin-top:5px;'><strong>Why this happened:</strong><ol style='margin: 5px 0 0 20px; padding: 0;'>";
                    a.explanationSteps.forEach(step => {
                        stepsHtml += `<li>${step}</li>`;
                    });
                    stepsHtml += "</ol></small>";
                }
                
                let typeHtml = a.type ? `<span class="badge" style="background:#555; font-size:0.7em;">[${a.type}]</span>` : "";

                tbody.innerHTML += `<tr>
                    <td class="text-${css == 'critical'?'red':(css=='high'?'yellow':'blue')} text-center"><strong>${a.severity}</strong></td>
                    <td><span class="badge bg-${css == 'critical'?'red':'green'}">${a.level}</span><br><br>${typeHtml}</td>
                    <td>${a.message}</td>
                    <td class="text-left" style="vertical-align: top;">${stepsHtml}</td>
                </tr>`;
            });
        }
        // 6. CORRELATION CHAINS:
        const corrContainer = document.getElementById("correlation-container");
        const chainBadge    = document.getElementById("chain-count-badge");
        if (data.correlationData && data.correlationData.length > 0) {
            chainBadge.style.display = "inline";
            chainBadge.innerText = data.correlationData.length + " chain(s)";
            const chainLabels = {
                "PHISHING": { icon: "🎣", label: "Step 1 — Suspicious URL detected",    cls: "text-yellow" },
                "LOGIN":    { icon: "🔐", label: "Step 2 — Multiple login attempts",     cls: "text-yellow" },
                "NETWORK":  { icon: "🌐", label: "Step 3 — Network activity triggered",  cls: "text-red"    }
            };
            let html = "";
            data.correlationData.forEach(item => {
                const isComplete = item.chain.includes("PHISHING") && item.chain.includes("LOGIN") && item.chain.includes("NETWORK");
                html += `<div class="process-box" style="margin-bottom:16px; border-left: 3px solid ${isComplete ? '#ff4b4b' : '#f0a500'};">
                    <p style="font-weight:600; margin-bottom:10px;">Entity: <code style="color:#4fc3f7;">${item.entity}</code></p>`;
                item.chain.forEach(stage => {
                    const info = chainLabels[stage] || { icon: "•", label: stage, cls: "text-muted" };
                    html += `<p class="${info.cls}">${info.icon} ${info.label}</p>`;
                });
                if (isComplete) {
                    html += `<p class="text-red" style="margin-top:10px; font-weight:700;">
                        🚨 Result → <strong>Coordinated Multi-Stage Attack Detected</strong></p>`;
                } else {
                    html += `<p class="text-yellow" style="margin-top:10px;">
                        ⏳ Partial chain — monitoring for further activity...</p>`;
                }
                html += `</div>`;
            });
            corrContainer.innerHTML = html;
        } else {
            chainBadge.style.display = "none";
            corrContainer.innerHTML = "<p class=\"text-muted text-center\">No correlated attack chains detected. System nominal.</p>";
        }

    } catch(e) {
        console.error("Polling fault:", e);
    }
}
