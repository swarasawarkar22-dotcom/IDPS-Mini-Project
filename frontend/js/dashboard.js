document.addEventListener('DOMContentLoaded', () => {
    // ── DOM References ────────────────────────────────────────
    const loginContainer    = document.getElementById('login-container');
    const dashboardContainer = document.getElementById('dashboard-container');
    const loginForm         = document.getElementById('login-form');
    const loginBtn          = document.getElementById('login-btn');
    const loginError        = document.getElementById('login-error');
    const logoutBtn         = document.getElementById('logout-btn');

    // ── State ─────────────────────────────────────────────────
    let token              = localStorage.getItem('ids_access_token');
    let threatChartInstance = null;
    let wsConnection        = null;
    let threatMap           = null;
    let wsLogs              = [];          // rolling buffer of last 50 packets
    let allLogs             = [];          // full log list for filtering
    let alertCount          = 0;
    let totalPackets        = 0;
    let totalAnomalies      = 0;
    let ppsCounter          = 0;          // packets this second
    let ppsHistory          = [];         // rolling PPS values
    let ppsLabels           = [];         // time labels for PPS
    let geoCache            = {};         // IP → {country, org, city, lat, lon}
    let currentSearchTerm   = '';

    const API_BASE = 'http://localhost:8000';
    const WS_BASE  = 'ws://localhost:8000';

    // Auto-show dashboard if already logged in
    if (token) showDashboard();

    // ── PPS ticker — count packets per second ─────────────────
    setInterval(() => {
        const now = new Date().toLocaleTimeString();
        ppsHistory.push(ppsCounter);
        ppsLabels.push(now);
        if (ppsHistory.length > 30) { ppsHistory.shift(); ppsLabels.shift(); }
        document.getElementById('stat-pps').textContent = ppsCounter;
        ppsCounter = 0;
        updateChart();
    }, 1000);

    // ── Authentication ────────────────────────────────────────
    loginForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const username = document.getElementById('username').value.trim();
        const password = document.getElementById('password').value;
        const btn = document.getElementById('login-btn');

        btn.textContent = 'Authenticating…';
        btn.disabled = true;

        try {
            // LOGIN
            const params = new URLSearchParams();
            params.append('username', username);
            params.append('password', password);

            const res = await fetch(`${API_BASE}/token`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                body: params
            });

            if (!res.ok) throw new Error('Invalid credentials. Please try again.');

            const data = await res.json();
            token = data.access_token;
            localStorage.setItem('ids_access_token', token);
            localStorage.setItem('ids_user_role', data.role || 'Analyst');
            loginError.classList.add('hidden');
            showDashboard();
        } catch (err) {
            loginError.textContent = err.message;
            loginError.classList.remove('hidden');
        } finally {
            btn.textContent = 'Authenticate →';
            btn.disabled = false;
        }
    });

    logoutBtn.addEventListener('click', () => {
        token = null;
        localStorage.removeItem('ids_access_token');
        localStorage.removeItem('ids_user_role');
        if (wsConnection) { wsConnection.close(); wsConnection = null; }
        loginContainer.classList.remove('hidden');
        dashboardContainer.classList.add('hidden');
        loginForm.reset();
        wsLogs = []; allLogs = []; alertCount = 0; totalPackets = 0; totalAnomalies = 0;
    });

    // ── Dashboard bootstrap ───────────────────────────────────
    function showDashboard() {
        loginContainer.classList.add('hidden');
        dashboardContainer.classList.remove('hidden');
        initChart();
        initMap();
        connectWebSocket();
        window.trackConnectedDevices();
    }

    // ── Chart.js — dual dataset: Threat Level + PPS ───────────
    function initChart() {
        const ctx = document.getElementById('threatChart').getContext('2d');
        if (threatChartInstance) threatChartInstance.destroy();

        threatChartInstance = new Chart(ctx, {
            type: 'line',
            data: {
                labels: [],
                datasets: [
                    {
                        label: 'Anomaly Threat Level',
                        data: [],
                        borderColor: 'rgba(255, 71, 87, 0.9)',
                        backgroundColor: 'rgba(255, 71, 87, 0.08)',
                        borderWidth: 2,
                        fill: true,
                        tension: 0.4,
                        pointRadius: 2,
                        yAxisID: 'yThreat',
                    },
                    {
                        label: 'Packets / Second',
                        data: [],
                        borderColor: 'rgba(0, 212, 255, 0.9)',
                        backgroundColor: 'rgba(0, 212, 255, 0.06)',
                        borderWidth: 2,
                        fill: true,
                        tension: 0.4,
                        pointRadius: 2,
                        yAxisID: 'yPPS',
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                animation: { duration: 200 },
                interaction: { mode: 'index', intersect: false },
                plugins: {
                    legend: {
                        labels: { color: '#9CA3AF', boxWidth: 12, font: { size: 11 } }
                    },
                    tooltip: {
                        backgroundColor: 'rgba(10,14,28,0.95)',
                        borderColor: 'rgba(0,212,255,0.3)',
                        borderWidth: 1,
                        titleColor: '#e8eaf0',
                        bodyColor: '#9CA3AF',
                    }
                },
                scales: {
                    x: {
                        ticks: { color: '#6b7a99', maxTicksLimit: 8, font: { size: 10 } },
                        grid: { color: 'rgba(255,255,255,0.04)' }
                    },
                    yThreat: {
                        position: 'left',
                        min: 0, max: 1,
                        ticks: { color: 'rgba(255,71,87,0.8)', font: { size: 10 } },
                        grid: { color: 'rgba(255,255,255,0.04)' },
                        title: { display: true, text: 'Threat', color: 'rgba(255,71,87,0.6)', font: { size: 10 } }
                    },
                    yPPS: {
                        position: 'right',
                        min: 0,
                        ticks: { color: 'rgba(0,212,255,0.8)', font: { size: 10 } },
                        grid: { drawOnChartArea: false },
                        title: { display: true, text: 'PPS', color: 'rgba(0,212,255,0.6)', font: { size: 10 } }
                    }
                }
            }
        });
    }

    function updateChart() {
        if (!threatChartInstance) return;
        
        // Use ppsLabels for X-axis (last 30 seconds)
        threatChartInstance.data.labels = ppsLabels.slice(-30);
        
        // Dataset 1: Average Threat Level per second (or 0 if no packets)
        // We'll just use the last known threat level for simplicity in this visualization
        const lastThreat = wsLogs.length > 0 ? wsLogs[wsLogs.length-1].threat_level : 0;
        
        // We need to keep a history of threat levels that matches ppsHistory
        if (!window._threatHistory) window._threatHistory = [];
        window._threatHistory.push(lastThreat);
        if (window._threatHistory.length > 30) window._threatHistory.shift();

        threatChartInstance.data.datasets[0].data = window._threatHistory;
        
        // Dataset 2: PPS history
        threatChartInstance.data.datasets[1].data = ppsHistory.slice(-30);
        
        threatChartInstance.update('none');
    }

    // ── Leaflet Map ───────────────────────────────────────────
    function initMap() {
        if (threatMap) return;
        threatMap = L.map('threat-map').setView([20, 0], 2);
        L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
            attribution: '&copy; OpenStreetMap contributors',
            className: 'map-tiles-dark'
        }).addTo(threatMap);
    }

    async function addThreatMarker(ip, reasons) {
        if (!token || !threatMap) return;

        // Check local cache first
        let geo = geoCache[ip];
        if (!geo) {
            try {
                const res = await fetch(`${API_BASE}/geo-ip/${ip}`, {
                    headers: { 'Authorization': `Bearer ${token}` }
                });
                if (res.ok) {
                    geo = await res.json();
                    geoCache[ip] = geo;
                }
            } catch (e) { return; }
        }

        if (!geo || (geo.lat === 0 && geo.lon === 0)) return;

        const pulseIcon = L.divIcon({
            className: '',
            html: `<span style="
                display:block; width:14px; height:14px;
                background:rgba(255,71,87,0.85);
                border: 2px solid #ff4757;
                border-radius:50%;
                box-shadow: 0 0 10px rgba(255,71,87,0.7), 0 0 20px rgba(255,71,87,0.4);
                animation: pulse-dot 1.5s ease-in-out infinite;
            "></span>`,
            iconSize: [14, 14],
            iconAnchor: [7, 7]
        });

        const reasonHtml = reasons && reasons.length
            ? `<br><span style="color:#ff4757;font-size:11px">${reasons.join(', ')}</span>`
            : '';

        L.marker([geo.lat, geo.lon], { icon: pulseIcon })
            .addTo(threatMap)
            .bindPopup(`
                <b style="color:#00d4ff">Threat: ${ip}</b><br>
                <span style="color:#9CA3AF">${geo.country}${geo.city ? ', ' + geo.city : ''}</span><br>
                <span style="color:#6b7a99;font-size:11px">${geo.org}</span>
                ${reasonHtml}
            `);
    }

    // ── Network Device Scanner ────────────────────────────────
    window.trackConnectedDevices = async function () {
        if (!token) return;
        const deviceList = document.getElementById('device-list');
        if (!deviceList) return;
        deviceList.innerHTML = '<li>Scanning…</li>';

        try {
            const response = await fetch(`${API_BASE}/api/scan-network`, {
                headers: { 'Authorization': `Bearer ${token}` }
            });
            const data = await response.json();
            deviceList.innerHTML = '';

            if (!data.connected_devices || data.connected_devices.length === 0) {
                deviceList.innerHTML = '<li>No other devices detected on LAN.</li>';
                return;
            }

            data.connected_devices.forEach(device => {
                const item = document.createElement('li');
                item.innerHTML = `<strong>${device.ip}</strong> &nbsp;|&nbsp; MAC: <code>${device.mac}</code>`;
                deviceList.appendChild(item);
            });
        } catch {
            deviceList.innerHTML = '<li style="color:#ff4757">ARP scan failed — check backend &amp; admin rights.</li>';
        }
    };

    setInterval(window.trackConnectedDevices, 30000);

    // ── WebSocket ─────────────────────────────────────────────
    function connectWebSocket() {
        if (!token) return;
        wsConnection = new WebSocket(`${WS_BASE}/ws/traffic`);

        wsConnection.onopen = () => console.log('[WS] Connected to live sniffer feed');

        wsConnection.onmessage = (event) => {
            try {
                const message = JSON.parse(event.data);

                if (message.type === 'traffic_update') {
                    const log = message.data;
                    totalPackets++;
                    ppsCounter++;
                    document.getElementById('stat-packets').textContent = totalPackets;

                    if (log.class === 'Anomaly') {
                        totalAnomalies++;
                        document.getElementById('stat-anomalies').textContent = totalAnomalies;
                        addThreatMarker(log.source, log.reasons);
                        
                        // Automatically trigger a security alert for high-threat anomalies
                        if (log.threat_level > 0.4) {
                            displaySecurityAlert({
                                message: `Suspicious activity detected from ${log.source} (${log.reasons.join(', ')})`,
                                severity: log.threat_level > 0.7 ? 'High' : 'Medium',
                                timestamp: log.timestamp
                            });
                        }
                    }

                    // Attach geo info if cached
                    log._geo = geoCache[log.source] || null;

                    wsLogs.push(log);
                    allLogs.unshift(log);
                    if (wsLogs.length > 50) wsLogs.shift();
                    if (allLogs.length > 200) allLogs.pop();

                    renderLogsTable(currentSearchTerm);
                }

                if (message.type === 'alert') {
                    displaySecurityAlert(message.data);
                }
            } catch (err) {
                console.error('[WS] Parse error:', err);
            }
        };

        wsConnection.onclose = () => {
            console.warn('[WS] Disconnected. Reconnecting in 3s…');
            setTimeout(connectWebSocket, 3000);
        };

        wsConnection.onerror = (e) => console.error('[WS] Error:', e);
    }

    // ── Security Alerts Panel ─────────────────────────────────
    function displaySecurityAlert(alertData) {
        alertCount++;
        document.getElementById('stat-alerts').textContent       = alertCount;
        document.getElementById('stat-alerts-badge').textContent = alertCount;

        const list = document.getElementById('alerts-list');
        if (!list) return;

        // Remove placeholder
        const placeholder = list.querySelector('.text-gray-600');
        if (placeholder) placeholder.remove();

        const sev = (alertData.severity || 'Low').toLowerCase();
        const sevClass = sev === 'critical' ? 'severity-critical'
                       : sev === 'high'     ? 'severity-high'
                       : sev === 'medium'   ? 'severity-medium'
                       :                     'severity-low';

        const li = document.createElement('li');
        li.className = 'bg-red-900/10 border-l-4 border-red-600/60 p-3 rounded-lg';
        li.innerHTML = `
            <div class="flex flex-col gap-1">
                <span class="text-white font-medium text-xs">${escapeHTML(alertData.message)}</span>
                <div class="flex justify-between items-center mt-1">
                    <span class="severity-badge ${sevClass}">${escapeHTML(alertData.severity)}</span>
                    <span class="text-gray-600 text-xs">${new Date(alertData.timestamp).toLocaleTimeString()}</span>
                </div>
            </div>`;
        list.prepend(li);

        // Keep only last 20 alerts displayed
        while (list.children.length > 20) list.removeChild(list.lastChild);
    }

    // ── Log Table Rendering ───────────────────────────────────
    window.filterLogsFromSearch = function(term) {
        currentSearchTerm = term.toLowerCase().trim();
        // sync both search bars
        const top = document.getElementById('top-search-bar');
        const bot = document.getElementById('log-search-bar');
        if (top && top.value.toLowerCase() !== currentSearchTerm) top.value = term;
        if (bot && bot.value.toLowerCase() !== currentSearchTerm) bot.value = term;
        renderLogsTable(currentSearchTerm);
    };

    function renderLogsTable(filter) {
        const tbody = document.getElementById('logs-table-body');
        if (!tbody) return;

        let logs = allLogs;
        if (filter) {
            logs = logs.filter(l => {
                const geo = geoCache[l.source];
                const country = geo ? geo.country.toLowerCase() : '';
                const org     = geo ? geo.org.toLowerCase()     : '';
                return (
                    (l.source     || '').toLowerCase().includes(filter) ||
                    (l.destination|| '').toLowerCase().includes(filter) ||
                    (l.proto      || '').toLowerCase().includes(filter) ||
                    (l.class      || '').toLowerCase().includes(filter) ||
                    country.includes(filter) ||
                    org.includes(filter)
                );
            });
        }

        tbody.innerHTML = '';
        if (!logs.length) {
            tbody.innerHTML = `<tr><td colspan="9" class="text-center text-gray-600 py-6">No matching packets.</td></tr>`;
            return;
        }

        logs.slice(0, 15).forEach(log => {
            const isAnomaly = log.class === 'Anomaly';
            const geo       = geoCache[log.source] || log._geo;
            const country   = geo ? `${geo.country}${geo.city ? ', ' + geo.city : ''}` : '—';
            const org       = geo ? geo.org : '';
            const threat    = parseFloat(log.threat_level) || 0;
            const threatClass = threat > 0.7 ? 'threat-high' : threat > 0.35 ? 'threat-medium' : 'threat-low';

            const row = document.createElement('tr');
            row.className = isAnomaly ? 'row-anomaly' : 'row-normal';
            row.innerHTML = `
                <td class="text-gray-400 font-mono" style="font-size:0.75rem">${new Date(log.timestamp).toLocaleTimeString()}</td>
                <td class="text-cyan-400 font-mono" style="font-size:0.75rem">${escapeHTML(log.source || '—')}</td>
                <td class="text-gray-400 font-mono" style="font-size:0.72rem">${escapeHTML((log.destination || '—').substring(0,20))}</td>
                <td><span class="text-xs font-mono bg-gray-800 px-2 py-0.5 rounded">${escapeHTML(log.proto || '—')}</span></td>
                <td class="text-gray-500 font-mono" style="font-size:0.72rem">${log.length || '—'}</td>
                <td style="font-size:0.72rem">
                    <span class="text-gray-300">${escapeHTML(country)}</span>
                    ${org ? `<br><span class="text-gray-600" style="font-size:0.68rem">${escapeHTML(org.substring(0,30))}</span>` : ''}
                </td>
                <td>
                    <span class="text-xs font-semibold ${isAnomaly ? 'text-red-400' : 'text-green-400'}">
                        ${isAnomaly ? '⚠ Anomaly' : '✓ Normal'}
                    </span>
                    ${log.reasons && log.reasons.length ? `<br><span class="text-gray-600" style="font-size:0.65rem">${escapeHTML(log.reasons.slice(0,2).join(', '))}</span>` : ''}
                </td>
                <td><span class="threat-pill ${threatClass}">${threat.toFixed(2)}</span></td>
                <td>
                    <button class="btn-block" onclick="window.blockIp('${escapeHTML(log.source)}')">Block</button>
                </td>`;
            tbody.appendChild(row);
        });
    }

    // ── Block IP ──────────────────────────────────────────────
    window.blockIp = async function (ip) {
        if (!confirm(`Block IP: ${ip}?`)) return;
        try {
            const res = await fetch(`${API_BASE}/block-ip`, {
                method: 'POST',
                headers: {
                    'Authorization': `Bearer ${token}`,
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({ ip })
            });
            if (res.ok) {
                displaySecurityAlert({
                    message: `IP ${ip} has been blocked via Windows Firewall.`,
                    severity: 'High',
                    timestamp: new Date().toISOString()
                });
            } else {
                alert('Block failed — make sure you are logged in as Admin.');
            }
        } catch (e) {
            alert('Block request error: ' + e.message);
        }
    };

    // ── Utility ───────────────────────────────────────────────
    function escapeHTML(str) {
        if (str == null) return '';
        return String(str).replace(/[&<>'"]/g, t => ({
            '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;'
        }[t]));
    }

}); // DOMContentLoaded