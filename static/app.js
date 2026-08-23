/**
 * shadow-intel Frontend Operations Controller
 * Dual-Mode UI: Consumer Protection (Simple) + Security Analyst (Pro)
 * Manages REST API, interactive threat graph, STIX exports, risk gauge, and complaint generation.
 */

let samplesCache = [];
let currentReport = null;
let currentStix = null;
let currentMode = 'simple'; // 'simple' or 'pro'

// DOM Elements
const rawTextarea = document.getElementById('raw-text');
const thresholdSlider = document.getElementById('gliner-threshold');
const thresholdValue = document.getElementById('threshold-value');
const saveToGraphToggle = document.getElementById('save-to-graph');
const analyzeBtn = document.getElementById('analyze-btn');
const analyzeBtnText = document.getElementById('analyze-btn-text');
const latencyBadge = document.getElementById('latency-badge');
const apiStatusDot = document.getElementById('api-status-dot');
const apiStatusText = document.getElementById('api-status-text');
const footerLatency = document.getElementById('footer-latency');
const footerTimestamp = document.getElementById('footer-timestamp');
const modeTag = document.getElementById('mode-tag');
const inputPanelTitle = document.getElementById('input-panel-title');
const inputLabel = document.getElementById('input-label');

// Initialize on page load
document.addEventListener('DOMContentLoaded', async () => {
    setupModeSwitcher();
    setupTabs();
    setupSlider();
    setupCanvas();
    setupComplaintActions();
    await checkHealth();
    await loadSamples();
    setInterval(checkHealth, 15000);
});

// =========================================
// DUAL-MODE SWITCHER
// =========================================
function setupModeSwitcher() {
    const simpleBtn = document.getElementById('mode-simple-btn');
    const proBtn = document.getElementById('mode-pro-btn');

    simpleBtn.addEventListener('click', () => switchMode('simple'));
    proBtn.addEventListener('click', () => switchMode('pro'));
}

function switchMode(mode) {
    currentMode = mode;
    const simpleBtn = document.getElementById('mode-simple-btn');
    const proBtn = document.getElementById('mode-pro-btn');
    const simpleDeck = document.getElementById('simple-mode-deck');
    const proDeck = document.getElementById('pro-mode-deck');
    const proControls = document.getElementById('pro-controls');

    if (mode === 'simple') {
        simpleBtn.classList.add('active');
        proBtn.classList.remove('active');
        simpleDeck.classList.add('active');
        simpleDeck.style.display = '';
        proDeck.classList.remove('active');
        proDeck.style.display = 'none';
        proControls.style.display = 'none';

        modeTag.textContent = 'CONSUMER GUARD';
        inputPanelTitle.textContent = 'Paste Suspicious Message';
        inputLabel.textContent = 'Paste any suspicious email, SMS, Telegram message, or dark web notice';
        analyzeBtnText.textContent = 'Check If This Is A Scam';
        analyzeBtn.querySelector('i').className = 'fas fa-shield-heart';
    } else {
        proBtn.classList.add('active');
        simpleBtn.classList.remove('active');
        proDeck.classList.add('active');
        proDeck.style.display = '';
        simpleDeck.classList.remove('active');
        simpleDeck.style.display = 'none';
        proControls.style.display = '';

        modeTag.textContent = 'CTI COCKPIT';
        inputPanelTitle.textContent = 'Raw Threat Ingestion';
        inputLabel.textContent = 'Paste Dark Web Notice / Telegram Dump / Exploit Auction';
        analyzeBtnText.textContent = 'Analyze Threat Intelligence';
        analyzeBtn.querySelector('i').className = 'fas fa-crosshairs';
    }
}

// =========================================
// TAB SWITCHING (Pro Mode)
// =========================================
function setupTabs() {
    const tabBtns = document.querySelectorAll('.tab-btn');
    const tabPanels = document.querySelectorAll('.tab-panel');

    tabBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            tabBtns.forEach(b => b.classList.remove('active'));
            tabPanels.forEach(p => p.classList.remove('active'));

            btn.classList.add('active');
            const targetId = btn.getAttribute('data-tab');
            const targetPanel = document.getElementById(targetId);
            if (targetPanel) {
                targetPanel.classList.add('active');
                if (targetId === 'tab-graph') {
                    renderGraph(currentReport);
                }
            }
        });
    });
}

// Threshold Slider
function setupSlider() {
    thresholdSlider.addEventListener('input', (e) => {
        thresholdValue.textContent = Number(e.target.value).toFixed(2);
    });
}

// =========================================
// API COMMUNICATION
// =========================================
async function checkHealth() {
    try {
        const res = await fetch('/api/health');
        if (res.ok) {
            const data = await res.json();
            apiStatusDot.style.background = 'var(--accent-emerald)';
            apiStatusDot.style.boxShadow = '0 0 8px var(--accent-emerald)';
            apiStatusText.textContent = 'ONLINE (v' + data.version + ')';
        } else {
            setOffline();
        }
    } catch (e) {
        setOffline();
    }
}

function setOffline() {
    apiStatusDot.style.background = 'var(--threat-crimson)';
    apiStatusDot.style.boxShadow = '0 0 8px var(--threat-crimson)';
    apiStatusText.textContent = 'DISCONNECTED';
}

// Load Prepackaged Samples
async function loadSamples() {
    try {
        const res = await fetch('/api/samples');
        if (!res.ok) return;
        samplesCache = await res.json();

        const container = document.getElementById('sample-buttons');
        container.innerHTML = '';

        samplesCache.forEach((s, idx) => {
            const btn = document.createElement('button');
            btn.className = `sample-btn ${idx === 0 ? 'active' : ''}`;
            btn.textContent = s.title.split('-')[0].trim() || s.id;
            btn.title = s.title;
            btn.addEventListener('click', () => {
                document.querySelectorAll('.sample-btn').forEach(b => b.classList.remove('active'));
                btn.classList.add('active');
                rawTextarea.value = s.text;
            });
            container.appendChild(btn);
        });

        // Set initial sample
        if (samplesCache.length > 0) {
            rawTextarea.value = samplesCache[0].text;
        }
    } catch (e) {
        console.error('Failed to load sample breaches:', e);
    }
}

// Clear Editor
document.getElementById('clear-btn')?.addEventListener('click', () => {
    rawTextarea.value = '';
    rawTextarea.focus();
});

// Copy Text
function copyToClipboard(text, btnElement) {
    navigator.clipboard.writeText(text).then(() => {
        const origText = btnElement ? btnElement.innerHTML : null;
        if (btnElement) {
            btnElement.innerHTML = '✓';
            setTimeout(() => { btnElement.innerHTML = origText; }, 1500);
        }
    });
}

// =========================================
// ANALYZE HANDLER
// =========================================
analyzeBtn.addEventListener('click', async () => {
    const text = rawTextarea.value.trim();
    if (!text) {
        alert('Please enter or select a message to analyze.');
        return;
    }

    analyzeBtn.classList.add('loading');
    const loadingText = currentMode === 'simple' ? 'Checking...' : 'Analyzing Intelligence...';
    analyzeBtn.innerHTML = `<i class="fas fa-satellite-dish fa-spin"></i> ${loadingText}`;

    const payload = {
        text: text,
        save_to_graph: saveToGraphToggle.checked,
        gliner_threshold: parseFloat(thresholdSlider.value)
    };

    try {
        const res = await fetch('/api/analyze', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });

        if (!res.ok) {
            const err = await res.json();
            throw new Error(err.detail || 'Analysis request failed.');
        }

        const data = await res.json();
        currentReport = data.report;
        currentStix = data.stix_bundle;

        // Always populate both modes so switching is seamless
        populateReport(data.report);
        populateStix(data.stix_bundle);
        populateConsumerMode(data.report);
        renderGraph(data.report);

        // Update Latency
        latencyBadge.textContent = `${data.report.processing_time_ms} ms`;
        footerLatency.textContent = `${data.report.processing_time_ms} ms`;
        footerTimestamp.textContent = data.report.timestamp;

    } catch (e) {
        alert('Error: ' + e.message);
    } finally {
        analyzeBtn.classList.remove('loading');
        const btnIcon = currentMode === 'simple' ? 'fa-shield-heart' : 'fa-crosshairs';
        const btnLabel = currentMode === 'simple' ? 'Check If This Is A Scam' : 'Analyze Threat Intelligence';
        analyzeBtn.innerHTML = `<i class="fas ${btnIcon}"></i> <span id="analyze-btn-text">${btnLabel}</span>`;
    }
});

// =========================================
// CONSUMER MODE POPULATION
// =========================================
function populateConsumerMode(report) {
    const assessment = report.plain_assessment;
    if (!assessment) return;

    // 1. Risk Gauge
    updateRiskGauge(assessment.risk_score, assessment.threat_level);

    // 2. Scenario Badge
    const badge = document.getElementById('risk-scenario-badge');
    const badgeText = document.getElementById('risk-scenario-text');
    badge.className = 'risk-scenario-badge level-' + assessment.threat_level.toLowerCase();
    badgeText.textContent = assessment.threat_scenario;

    // Update badge icon
    const badgeIcon = badge.querySelector('i');
    const iconMap = {
        'CRITICAL': 'fa-skull-crossbones',
        'HIGH': 'fa-triangle-exclamation',
        'MEDIUM': 'fa-exclamation-circle',
        'LOW': 'fa-check-circle'
    };
    badgeIcon.className = 'fas ' + (iconMap[assessment.threat_level] || 'fa-question-circle');

    // 3. Summary Card
    const summaryBody = document.getElementById('summary-body');
    summaryBody.innerHTML = `<p style="line-height: 1.8;">${escapeHtml(assessment.plain_summary)}</p>`;

    // 4. Demands Card
    const demandsBody = document.getElementById('demands-body');
    demandsBody.innerHTML = assessment.attacker_demands.map(d =>
        `<div class="demand-item">${escapeHtml(d)}</div>`
    ).join('');

    // 5. Action Checklist Card
    const actionsBody = document.getElementById('actions-body');
    actionsBody.innerHTML = assessment.action_checklist.map((a, i) =>
        `<div class="action-item"><strong>${i + 1}.</strong> <span>${escapeHtml(a)}</span></div>`
    ).join('');

    // 6. IT Questions Card
    const itBody = document.getElementById('it-questions-body');
    itBody.innerHTML = assessment.it_questions.map((q, i) =>
        `<div class="question-item"><strong>Q${i + 1}.</strong> <span>${escapeHtml(q)}</span></div>`
    ).join('');

    // 7. Complaint Section
    const complaintSection = document.getElementById('complaint-section');
    complaintSection.style.display = '';
    const complaintPreview = document.getElementById('complaint-preview');
    complaintPreview.textContent = assessment.complaint_draft;
}

function updateRiskGauge(score, level) {
    const arc = document.getElementById('risk-gauge-arc');
    const scoreText = document.getElementById('risk-gauge-score');
    const labelText = document.getElementById('risk-gauge-label');

    // Arc total length (semicircle): ~251.2
    const maxLen = 251.2;
    const offset = maxLen - (score / 100) * maxLen;
    arc.style.transition = 'stroke-dashoffset 1s ease-out, stroke 0.5s ease';
    arc.setAttribute('stroke-dashoffset', offset);

    // Color by level
    const colorMap = {
        'LOW': 'var(--accent-emerald)',
        'MEDIUM': 'var(--warn-amber)',
        'HIGH': 'var(--risk-orange)',
        'CRITICAL': 'var(--threat-crimson)'
    };
    arc.setAttribute('stroke', colorMap[level] || 'var(--primary-cyan)');

    scoreText.textContent = score;
    labelText.textContent = level + ' RISK';
}

// =========================================
// COMPLAINT ACTIONS
// =========================================
function setupComplaintActions() {
    document.getElementById('copy-complaint-btn')?.addEventListener('click', function () {
        const report = currentReport;
        if (!report?.plain_assessment?.complaint_draft) return;
        copyToClipboard(report.plain_assessment.complaint_draft, this);
    });

    document.getElementById('download-complaint-btn')?.addEventListener('click', function () {
        const report = currentReport;
        if (!report?.plain_assessment?.complaint_draft) return;
        const blob = new Blob([report.plain_assessment.complaint_draft], { type: 'text/plain' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `cybercrime_complaint_${Date.now()}.txt`;
        a.click();
        URL.revokeObjectURL(url);
    });

    document.getElementById('copy-it-questions-btn')?.addEventListener('click', function () {
        const report = currentReport;
        if (!report?.plain_assessment?.it_questions) return;
        const text = report.plain_assessment.it_questions.map((q, i) => `${i + 1}. ${q}`).join('\n');
        copyToClipboard(text, this);
    });
}

// =========================================
// PRO MODE: IOC CARDS & BADGES
// =========================================
function populateReport(report) {
    document.getElementById('count-actors').textContent = report.threat_actors.length;
    document.getElementById('count-malware').textContent = report.malware_families.length;
    document.getElementById('count-targets').textContent = report.targeted_organizations.length;
    document.getElementById('count-cves').textContent = report.cves.length;
    document.getElementById('count-ips').textContent = report.ip_addresses.length;
    document.getElementById('count-wallets').textContent = report.crypto_wallets.length;
    document.getElementById('count-upis').textContent = report.upi_ids.length;
    
    const hashCount = (report.hashes.md5?.length || 0) + (report.hashes.sha1?.length || 0) + (report.hashes.sha256?.length || 0);
    document.getElementById('count-hashes').textContent = hashCount;

    // Badges
    renderChips('card-actors', report.threat_actors, 'chip-crimson', 'fa-user-ninja');
    renderChips('card-malware', report.malware_families, 'chip-purple', 'fa-virus');
    renderChips('card-targets', report.targeted_organizations, 'chip-amber', 'fa-building');
    renderChips('card-cves', report.cves, 'chip-orange', 'fa-shield-halved', (cve) => `https://nvd.nist.gov/vuln/detail/${cve}`);
    renderChips('card-ips', report.ip_addresses, 'chip-cyan', 'fa-network-wired');
    renderWalletChips('card-wallets', report.crypto_wallets);
    renderChips('card-upis', report.upi_ids, 'chip-emerald', 'fa-receipt');
    renderHashChips('card-hashes', report.hashes);
}

function renderChips(containerId, items, chipClass, iconClass, linkGenerator = null) {
    const container = document.getElementById(containerId);
    if (!container) return;
    container.innerHTML = '';

    if (!items || items.length === 0) {
        container.innerHTML = '<span class="empty-chip-state">None identified</span>';
        return;
    }

    items.forEach(item => {
        const chip = document.createElement('div');
        chip.className = `entity-chip ${chipClass}`;
        
        let content = `<i class="fas ${iconClass}"></i> <span>${escapeHtml(item)}</span>`;
        if (linkGenerator) {
            content += `<a href="${linkGenerator(item)}" target="_blank" style="color:inherit;opacity:0.7;margin-left:4px;"><i class="fas fa-external-link-alt" style="font-size:10px;"></i></a>`;
        }
        content += `<button class="copy-btn" onclick="copyToClipboard('${item}', this)" title="Copy"><i class="far fa-copy"></i></button>`;
        
        chip.innerHTML = content;
        container.appendChild(chip);
    });
}

function renderWalletChips(containerId, wallets) {
    const container = document.getElementById(containerId);
    if (!container) return;
    container.innerHTML = '';

    if (!wallets || wallets.length === 0) {
        container.innerHTML = '<span class="empty-chip-state">None identified</span>';
        return;
    }

    wallets.forEach(w => {
        const chip = document.createElement('div');
        chip.className = 'entity-chip chip-amber';
        chip.innerHTML = `
            <i class="fab fa-bitcoin"></i> 
            <strong>${w.currency}:</strong> <span>${escapeHtml(w.address)}</span>
            <button class="copy-btn" onclick="copyToClipboard('${w.address}', this)" title="Copy Address"><i class="far fa-copy"></i></button>
        `;
        container.appendChild(chip);
    });
}

function renderHashChips(containerId, hashes) {
    const container = document.getElementById(containerId);
    if (!container) return;
    container.innerHTML = '';

    let allHashes = [];
    if (hashes.sha256) hashes.sha256.forEach(h => allHashes.push({ type: 'SHA-256', val: h }));
    if (hashes.sha1) hashes.sha1.forEach(h => allHashes.push({ type: 'SHA-1', val: h }));
    if (hashes.md5) hashes.md5.forEach(h => allHashes.push({ type: 'MD5', val: h }));

    if (allHashes.length === 0) {
        container.innerHTML = '<span class="empty-chip-state">None identified</span>';
        return;
    }

    allHashes.forEach(h => {
        const chip = document.createElement('div');
        chip.className = 'entity-chip chip-cyan';
        chip.innerHTML = `
            <i class="fas fa-fingerprint"></i> 
            <small style="opacity:0.8">${h.type}:</small> <span>${escapeHtml(h.val)}</span>
            <button class="copy-btn" onclick="copyToClipboard('${h.val}', this)" title="Copy Hash"><i class="far fa-copy"></i></button>
        `;
        container.appendChild(chip);
    });
}

// Populate STIX 2.1 Tab
function populateStix(stixBundle) {
    const codeBlock = document.getElementById('stix-code');
    if (!codeBlock) return;
    codeBlock.textContent = JSON.stringify(stixBundle, null, 2);
}

// STIX Actions
document.getElementById('copy-stix-btn')?.addEventListener('click', function() {
    if (!currentStix) return;
    copyToClipboard(JSON.stringify(currentStix, null, 2), this);
});

document.getElementById('download-stix-btn')?.addEventListener('click', function() {
    if (!currentStix) return;
    const blob = new Blob([JSON.stringify(currentStix, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `stix_threat_bundle_${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
});

// =========================================
// INTERACTIVE THREAT KNOWLEDGE GRAPH (CANVAS)
// =========================================
let canvas, ctx;
let nodes = [];
let links = [];
let isDragging = false;
let draggedNode = null;
let animFrameId = null;

function setupCanvas() {
    canvas = document.getElementById('graph-canvas');
    if (!canvas) return;
    ctx = canvas.getContext('2d');

    function resize() {
        const rect = canvas.parentElement.getBoundingClientRect();
        canvas.width = rect.width;
        canvas.height = rect.height;
        if (currentReport) renderGraph(currentReport);
    }

    window.addEventListener('resize', resize);
    setTimeout(resize, 100);

    // Mouse Interaction
    canvas.addEventListener('mousedown', (e) => {
        const pos = getMousePos(e);
        for (let i = nodes.length - 1; i >= 0; i--) {
            const n = nodes[i];
            const dx = pos.x - n.x;
            const dy = pos.y - n.y;
            if (Math.sqrt(dx * dx + dy * dy) < n.radius + 4) {
                isDragging = true;
                draggedNode = n;
                break;
            }
        }
    });

    canvas.addEventListener('mousemove', (e) => {
        if (isDragging && draggedNode) {
            const pos = getMousePos(e);
            draggedNode.x = pos.x;
            draggedNode.y = pos.y;
        }
    });

    window.addEventListener('mouseup', () => {
        isDragging = false;
        draggedNode = null;
    });
}

function getMousePos(e) {
    const rect = canvas.getBoundingClientRect();
    return {
        x: e.clientX - rect.left,
        y: e.clientY - rect.top
    };
}

function renderGraph(report) {
    if (!canvas || !report) return;
    if (animFrameId) cancelAnimationFrame(animFrameId);

    nodes = [];
    links = [];

    const cx = canvas.width / 2;
    const cy = canvas.height / 2;

    // Node Type Colors
    const colors = {
        actor: '#ef4444',
        malware: '#a855f7',
        target: '#f59e0b',
        cve: '#f97316',
        ip: '#00e5ff',
        wallet: '#eab308',
        upi: '#10b981'
    };

    // 1. Build Nodes
    report.threat_actors.forEach((a, i) => {
        nodes.push({ id: `actor_${a}`, label: a, type: 'Threat Actor', color: colors.actor, radius: 22, x: cx - 180 + (i * 40), y: cy - 80 });
    });

    report.malware_families.forEach((m, i) => {
        nodes.push({ id: `malware_${m}`, label: m, type: 'Malware', color: colors.malware, radius: 20, x: cx + (i * 40), y: cy });
    });

    report.targeted_organizations.forEach((t, i) => {
        nodes.push({ id: `target_${t}`, label: t, type: 'Victim', color: colors.target, radius: 20, x: cx + 180 + (i * 40), y: cy - 80 });
    });

    report.cves.forEach((c, i) => {
        nodes.push({ id: `cve_${c}`, label: c, type: 'CVE', color: colors.cve, radius: 18, x: cx - 60, y: cy + 130 + (i * 30) });
    });

    report.ip_addresses.forEach((ip, i) => {
        nodes.push({ id: `ip_${ip}`, label: ip, type: 'C2 Node', color: colors.ip, radius: 18, x: cx + 120, y: cy + 130 + (i * 30) });
    });

    report.crypto_wallets.forEach((w, i) => {
        nodes.push({ id: `wallet_${w.address}`, label: `${w.currency}:${w.address.slice(0, 8)}...`, type: 'Wallet', color: colors.wallet, radius: 16, x: cx - 220, y: cy + 80 + (i * 30) });
    });

    report.upi_ids.forEach((upi, i) => {
        nodes.push({ id: `upi_${upi}`, label: upi, type: 'UPI', color: colors.upi, radius: 16, x: cx - 220, y: cy - 160 + (i * 30) });
    });

    // 2. Build Links
    report.threat_actors.forEach(actor => {
        report.malware_families.forEach(malware => {
            links.push({ from: `actor_${actor}`, to: `malware_${malware}`, label: 'USES' });
        });
        report.targeted_organizations.forEach(target => {
            links.push({ from: `actor_${actor}`, to: `target_${target}`, label: 'TARGETS' });
        });
        report.crypto_wallets.forEach(wallet => {
            links.push({ from: `actor_${actor}`, to: `wallet_${wallet.address}`, label: 'DEMANDS' });
        });
        report.upi_ids.forEach(upi => {
            links.push({ from: `actor_${actor}`, to: `upi_${upi}`, label: 'PAYMENT' });
        });
    });

    report.malware_families.forEach(malware => {
        report.cves.forEach(cve => {
            links.push({ from: `malware_${malware}`, to: `cve_${cve}`, label: 'EXPLOITS' });
        });
        report.ip_addresses.forEach(ip => {
            links.push({ from: `malware_${malware}`, to: `ip_${ip}`, label: 'BEACONS' });
        });
    });

    // Animate Graph Canvas
    function animate() {
        ctx.clearRect(0, 0, canvas.width, canvas.height);

        // Draw Links
        links.forEach(link => {
            const source = nodes.find(n => n.id === link.from);
            const target = nodes.find(n => n.id === link.to);
            if (!source || !target) return;

            ctx.beginPath();
            ctx.moveTo(source.x, source.y);
            ctx.lineTo(target.x, target.y);
            ctx.strokeStyle = 'rgba(255, 255, 255, 0.2)';
            ctx.lineWidth = 1.5;
            ctx.stroke();

            // Link Label
            const midX = (source.x + target.x) / 2;
            const midY = (source.y + target.y) / 2;
            ctx.fillStyle = 'rgba(148, 163, 184, 0.8)';
            ctx.font = '10px JetBrains Mono';
            ctx.fillText(link.label, midX - 12, midY - 4);
        });

        // Draw Nodes
        nodes.forEach(n => {
            // Glow
            ctx.beginPath();
            ctx.arc(n.x, n.y, n.radius + 4, 0, Math.PI * 2);
            ctx.fillStyle = hexToRgba(n.color, 0.2);
            ctx.fill();

            // Core
            ctx.beginPath();
            ctx.arc(n.x, n.y, n.radius, 0, Math.PI * 2);
            ctx.fillStyle = n.color;
            ctx.fill();
            ctx.strokeStyle = '#040813';
            ctx.lineWidth = 2;
            ctx.stroke();

            // Label
            ctx.fillStyle = '#ffffff';
            ctx.font = '11px Space Grotesk';
            ctx.textAlign = 'center';
            ctx.fillText(n.label, n.x, n.y + n.radius + 14);
        });

        animFrameId = requestAnimationFrame(animate);
    }

    animate();
}

function hexToRgba(hex, alpha) {
    const r = parseInt(hex.slice(1, 3), 16);
    const g = parseInt(hex.slice(3, 5), 16);
    const b = parseInt(hex.slice(5, 7), 16);
    return `rgba(${r}, ${g}, ${b}, ${alpha})`;
}

function escapeHtml(str) {
    if (!str) return '';
    return str.replace(/[&<>"']/g, (m) => ({
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#39;'
    }[m]));
}


// =========================================
// CHATBOX — Gemini-Powered Cyber Security Assistant
// =========================================
let chatHistory = [];
let chatOpen = false;

function setupChatbox() {
    const fab = document.getElementById('chatbox-fab');
    const container = document.getElementById('chatbox-container');
    const closeBtn = document.getElementById('chatbox-close');
    const input = document.getElementById('chatbox-input');
    const sendBtn = document.getElementById('chatbox-send');

    if (!fab || !container) return;

    // Toggle open/close
    fab.addEventListener('click', () => {
        chatOpen = true;
        container.classList.add('open');
        fab.classList.add('hidden');
        input.focus();
    });

    closeBtn.addEventListener('click', () => {
        chatOpen = false;
        container.classList.remove('open');
        fab.classList.remove('hidden');
    });

    // Send on button click
    sendBtn.addEventListener('click', () => sendChatMessage());

    // Send on Enter
    input.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' && !e.shiftKey) {
            e.preventDefault();
            sendChatMessage();
        }
    });
}

async function sendChatMessage() {
    const input = document.getElementById('chatbox-input');
    const sendBtn = document.getElementById('chatbox-send');
    const message = input.value.trim();
    if (!message) return;

    // Add user message to UI
    appendChatMessage('user', message);
    chatHistory.push({ role: 'user', text: message });
    input.value = '';
    input.disabled = true;
    sendBtn.disabled = true;

    // Show typing indicator
    const typingEl = appendTypingIndicator();

    // Build request payload
    const payload = {
        message: message,
        history: chatHistory.slice(0, -1), // exclude the message we just sent (it's in `message`)
        report_context: currentReport || null,
    };

    try {
        const res = await fetch('/api/chat', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
        });

        const data = await res.json();
        const reply = data.reply || 'Sorry, I could not generate a response.';

        // Remove typing indicator and show reply
        typingEl.remove();
        appendChatMessage('assistant', reply);
        chatHistory.push({ role: 'model', text: reply });

        // Update status if unavailable
        if (!data.available) {
            document.getElementById('chatbox-status').textContent = '⚠️ API key required';
        }

    } catch (e) {
        typingEl.remove();
        appendChatMessage('assistant', '⚠️ Connection error. Please check that the server is running.');
    } finally {
        input.disabled = false;
        sendBtn.disabled = false;
        input.focus();
    }
}

function appendChatMessage(role, text) {
    const container = document.getElementById('chatbox-messages');
    const msgDiv = document.createElement('div');
    msgDiv.className = `chat-msg ${role}`;

    const bubble = document.createElement('div');
    bubble.className = 'chat-msg-bubble';
    bubble.textContent = text;

    msgDiv.appendChild(bubble);
    container.appendChild(msgDiv);
    container.scrollTop = container.scrollHeight;
}

function appendTypingIndicator() {
    const container = document.getElementById('chatbox-messages');
    const msgDiv = document.createElement('div');
    msgDiv.className = 'chat-msg assistant';
    msgDiv.id = 'typing-indicator-msg';

    const bubble = document.createElement('div');
    bubble.className = 'chat-msg-bubble';
    bubble.innerHTML = '<div class="typing-indicator"><span></span><span></span><span></span></div>';

    msgDiv.appendChild(bubble);
    container.appendChild(msgDiv);
    container.scrollTop = container.scrollHeight;
    return msgDiv;
}

// Initialize chatbox alongside everything else
document.addEventListener('DOMContentLoaded', () => {
    setupChatbox();
});

