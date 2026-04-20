// Configuration
const API_URL = "http://localhost:8080/api";
let currentUser = "";
let dashboardInterval;

// Authentication
async function authRequest(endpoint) {
    const user = document.getElementById("username").value;
    const pass = document.getElementById("password").value;
    const msgLabel = document.getElementById("auth-msg");

    if (!user || !pass) {
        msgLabel.innerText = "Please fill all fields.";
        msgLabel.className = "text-danger";
        return;
    }

    try {
        const response = await fetch(`${API_URL}/${endpoint}`, {
            method: 'POST',
            body: `username=${user}&password=${pass}`,
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
        });
        
        const data = await response.json();
        
        if (response.ok) {
            currentUser = user;
            document.getElementById("user-display").innerHTML = `Logged in as: <b>${user}</b>`;
            document.getElementById("auth-screen").style.display = "none";
            document.getElementById("dashboard").style.display = "block";
            
            // Start polling dashboard data
            fetchDashboardData();
            dashboardInterval = setInterval(fetchDashboardData, 2000);
        } else {
            msgLabel.innerText = data.message;
            msgLabel.className = "text-danger";
        }
    } catch (e) {
        msgLabel.innerText = "Error connecting to server. Is Java running?";
        msgLabel.className = "text-danger";
    }
}

function login() { authRequest('login'); }
function signup() { authRequest('signup'); }
function logout() {
    currentUser = "";
    clearInterval(dashboardInterval);
    document.getElementById("auth-screen").style.display = "flex";
    document.getElementById("dashboard").style.display = "none";
    document.getElementById("username").value = "";
    document.getElementById("password").value = "";
}

// Actions
async function analyzeUrl() {
    const url = document.getElementById("url-input").value;
    if (!url) return;

    const encodedParts = `url=${encodeURIComponent(url)}&user=${currentUser}`;
    const response = await fetch(`${API_URL}/analyze_url`, {
        method: 'POST',
        body: encodedParts,
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
    });
    const data = await response.json();
    
    const resultP = document.getElementById("url-result");
    resultP.innerText = data.message;
    resultP.className = data.isPhishing ? "text-danger" : "text-success";
    fetchDashboardData();
}

async function simulateLoginFail() {
    const ip = document.getElementById("ip-input").value;
    if (!ip) return;

    await fetch(`${API_URL}/simulate_login`, {
        method: 'POST',
        body: `ip=${ip}`,
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
    });
    
    const resP = document.getElementById("login-result");
    resP.innerText = `Sent failure from ${ip}. Check Alerts below if >5 fails.`;
    resP.className = "text-success";
    fetchDashboardData();
}

// Data Polling
async function fetchDashboardData() {
    try {
        const response = await fetch(`${API_URL}/dashboard_data`);
        const data = await response.json();
        
        // Update Stats
        const pathData = data.pathSummary; 
        document.getElementById("path-summary").innerText = "> " + pathData;
        
        // Extract basic data via string manipulation for visual effect
        let match1 = pathData.match(/Radius:\s*(\d+)%/);
        if (match1) document.getElementById("blast-radius").innerText = match1[1] + "%";
        
        let match2 = pathData.match(/Database':\s*(\d+)\s*units/);
        if (match2) document.getElementById("time-to-db").innerText = match2[1] + " units";

        // Render Alerts Table
        const alertsBody = document.getElementById("alerts-body");
        alertsBody.innerHTML = "";
        
        if (data.alerts.length === 0) {
            alertsBody.innerHTML = "<tr><td colspan='3' style='text-align:center;'>No threats detected.</td></tr>";
        } else {
            data.alerts.forEach(alert => {
                let cssLevel = alert.level.toLowerCase();
                let row = `<tr>
                    <td class="level-${cssLevel}">${alert.level}</td>
                    <td>${alert.severity}/100</td>
                    <td>${alert.message}</td>
                </tr>`;
                alertsBody.insertAdjacentHTML('beforeend', row);
            });
        }
    } catch (e) {
        console.error("Polling error", e);
    }
}
