// --- 1. MATRIX RAIN ---
const canvas = document.getElementById('binary-canvas');
const ctx = canvas.getContext('2d');
canvas.width = window.innerWidth;
canvas.height = window.innerHeight;
const cols = Math.floor(canvas.width / 20);
const drops = Array(cols).fill(0);

function draw() {
    ctx.fillStyle = 'rgba(5, 8, 10, 0.1)';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = '#39ff14';
    ctx.font = '15px monospace';

    for (let i = 0; i < drops.length; i++) {
        if (i < cols * 0.3 || i > cols * 0.7) { 
            const text = Math.random() > 0.5 ? "1" : "0";
            ctx.fillText(text, i * 20, drops[i] * 20);
            if (drops[i] * 20 > canvas.height && Math.random() > 0.975) drops[i] = 0;
            drops[i]++;
        }
    }
}
setInterval(draw, 50);

// --- 2. LOAD HISTORY ---
async function loadHistory() {
    try {
        const res = await fetch('http://127.0.0.1:5000/api/history');
        const data = await res.json();
        const body = document.getElementById('history-body');
        body.innerHTML = "";

        data.forEach(row => {
            const riskColor = row[1] === 'SECURE' ? '#39ff14' : '#ff3c5a';
            body.innerHTML += `<tr>
                <td>${row[0]}</td>
                <td style="color:${riskColor}">${row[1]}</td>
                <td style="color:${riskColor}">${row[2] === 0 ? 'CLEAN' : 'BREACHED'}</td>
                <td>${row[3]}</td>
            </tr>`;
        });
    } catch (e) { console.log("Database connection error"); }
}

window.onload = loadHistory;

// --- 3. SCAN LOGIC ---
async function runRealScan() {
    const domain = document.getElementById('domain-input').value.trim();
    const errorBox = document.getElementById('error-msg');
    const intelArea = document.getElementById('intel-area');
    const resultsArea = document.getElementById('results-area');
    const reportBox = document.getElementById('intel-report-box');

    if (!domain.includes('.') || domain.length < 4) {
        errorBox.style.display = "block";
        return;
    }

    errorBox.style.display = "none";
    intelArea.style.display = "block";
    resultsArea.style.display = "grid";
    reportBox.style.display = "none"; // Reset report box

    document.getElementById('v-spf').innerText = "SCANNING...";
    document.getElementById('v-dmarc').innerText = "SCANNING...";
    document.getElementById('v-leaked').innerText = "ANALYZING...";

    try {
        const response = await fetch(`http://127.0.0.1:5000/api/scan?domain=${domain}`);
        
        if (!response.ok) {
            document.getElementById('v-spf').innerText = "NOT FOUND";
            document.getElementById('v-dmarc').innerText = "NOT FOUND";
            return;
        }

        const data = await response.json();

        // UI Update (Basic Records)
        document.getElementById('v-spf').innerText = data.spf;
        document.getElementById('v-dmarc').innerText = data.dmarc;
        
        // Dark Web Dashboard Update
        const leakedElement = document.getElementById('v-leaked');
        leakedElement.innerText = data.threat_status;
        leakedElement.style.color = (data.threat_status === "CRITICAL") ? "#ff3c5a" : "#39ff14";

        // --- NEW: Detailed Threat Intel Report Box ---
        if (data.threat_status === "CRITICAL") {
            reportBox.style.display = "block";
            document.getElementById('v-intel-msg').innerText = data.intel_msg;
            document.getElementById('v-actor-name').innerText = data.threat_actor;
            document.getElementById('v-timer').innerText = data.timer;
        }

        // Fake Domains Update
        const fakeDiv = document.getElementById('v-fakes');
        fakeDiv.innerHTML = "";
        data.fake_sites.forEach(site => {
            fakeDiv.innerHTML += `<div>> ${site}</div>`;
        });

        loadHistory();

    } catch (err) {
        console.error("Fetch Error:", err);
        alert("Make sure Python app.py is running!");
    }
}