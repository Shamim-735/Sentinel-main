// Chart.js Configuration
let osChart;
window.globalData = { results: [] };

function initCharts() {
    const canvas = document.getElementById('osChart');
    if (!canvas) {
        return;
    }

    const ctx = canvas.getContext('2d');
    osChart = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: ['Windows', 'Linux', 'IoT', 'Unknown'],
            datasets: [{
                data: [0, 0, 0, 0],
                backgroundColor: ['#38bdf8', '#4ade80', '#fbbf24', '#94a3b8']
            }]
        },
        options: { plugins: { legend: { display: false } } }
    });
}

// Navigation Logic
function showSection(sectionId, navElement) {
    document.querySelectorAll('.content-section').forEach(s => s.classList.add('hidden'));
    const targetSection = document.getElementById(sectionId);
    if (targetSection) {
        targetSection.classList.remove('hidden');
    }
    
    document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
    if (navElement) {
        navElement.classList.add('active');
    }
}

// API Calls
async function startDiscovery() {
    showToast("Starting Network Discovery...");
    const targetInput = document.getElementById('target-input');
    const target = targetInput ? targetInput.value.trim() : '';
    const response = await fetch(`/api/discover${target ? `?target=${encodeURIComponent(target)}` : ''}`);
    const devices = await response.json();
    
    updateDeviceTable(devices);
    updateDashboardStats(devices);
    showToast("Discovery Completed!", "success");
}

async function scanPorts(target) {
    showToast(`Auditing ${target}...`);
    const response = await fetch('/api/full_audit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target })
    });

    const data = await response.json();
    window.globalData = data;

    const totalOpenPorts = (data.results || []).reduce(
        (sum, host) => sum + (host.open_ports ? host.open_ports.length : 0),
        0
    );
    const openPortCount = document.getElementById('open-port-count');
    if (openPortCount) {
        openPortCount.textContent = String(totalOpenPorts);
    }

    renderSecurityAssessment();
    showToast(`Audit completed for ${target}`, 'success');
}

function updateDeviceTable(devices) {
    const tbody = document.getElementById('device-list');
    if (!tbody) {
        return;
    }

    tbody.innerHTML = devices.map(d => `
        <tr>
            <td>${d.ip}</td>
            <td>${d.mac}</td>
            <td>${d.os}</td>
            <td><span class="status-online">${d.status}</span></td>
            <td><button onclick="scanPorts('${d.ip}')">Scan</button></td>
        </tr>
    `).join('');
}

function updateDashboardStats(devices) {
    const deviceCount = document.getElementById('device-count');
    const openPortCount = document.getElementById('open-port-count');
    const osBreakdown = { Windows: 0, Linux: 0, IoT: 0, Unknown: 0 };

    devices.forEach(device => {
        if (device.os && osBreakdown.hasOwnProperty(device.os)) {
            osBreakdown[device.os] += 1;
        } else if (device.os && device.os.includes('Windows')) {
            osBreakdown.Windows += 1;
        } else if (device.os && device.os.includes('Linux')) {
            osBreakdown.Linux += 1;
        } else {
            osBreakdown.Unknown += 1;
        }
    });

    if (deviceCount) {
        deviceCount.textContent = String(devices.length);
    }

    if (openPortCount) {
        openPortCount.textContent = '0';
    }

    if (osChart) {
        osChart.data.datasets[0].data = [
            osBreakdown.Windows,
            osBreakdown.Linux,
            osBreakdown.IoT,
            osBreakdown.Unknown
        ];
        osChart.update();
    }
}

function downloadReport(format) {
    window.location.href = `/api/export/${format}`;
    showToast(`Downloading ${format.toUpperCase()} Report...`, 'success');
}

// Function to render the Security Assessment tab
function renderSecurityAssessment() {
    const container = document.getElementById('security-assessment-view');
    if (!container) {
        return;
    }

    let html = '<h3>Vulnerability Findings</h3>';
    
    const results = window.globalData?.results || [];
    if (results.length === 0) {
        container.innerHTML = '<p>No audit results yet. Run a scan to populate findings.</p>';
        return;
    }

    results.forEach(host => {
        (host.findings || []).forEach(f => {
            html += `
            <div class="glass-card">
                <div class="badge ${f.severity.toLowerCase()}">${f.severity}</div>
                <h4>${f.desc} on ${host.ip}</h4>
                <p>Port: ${f.port} | Service: ${f.name || 'Unknown'}</p>
                <p style="color: var(--accent-green)">Fix: ${f.fix}</p>
            </div>`;
        });
    });
    container.innerHTML = html;
}

function showToast(msg, type='info') {
    // Simple notification implementation...
    console.log(`[${type}] ${msg}`);
}

window.onload = () => {
    initCharts();
    renderSecurityAssessment();
};

