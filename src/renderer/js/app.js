/**
 * TITAN-Web Analyser - Main Application JavaScript
 * Handles UI interactions, navigation, and analysis coordination
 */

// Application State
const AppState = {
    currentPage: 'dashboard',
    isScanning: false,
    scanProgress: 0,
    targetUrl: '',
    findings: [],
    severityCounts: {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        info: 0
    }
};

// DOM Elements Cache
const DOM = {};

/**
 * Initialize the application
 */
function initializeApp() {
    cacheDOM();
    setupEventListeners();
    setupAPIListeners();
    loadAppInfo();
    console.log('TITAN-Web Analyser initialized');
}

/**
 * Cache frequently used DOM elements
 */
function cacheDOM() {
    // Navigation
    DOM.navItems = document.querySelectorAll('.nav-item');
    DOM.pages = document.querySelectorAll('.page');
    DOM.pageTitle = document.getElementById('page-title');

    // Dashboard
    DOM.targetUrl = document.getElementById('target-url');
    DOM.btnScan = document.getElementById('btn-scan');
    DOM.progressCard = document.getElementById('progress-card');
    DOM.progressFill = document.getElementById('progress-fill');
    DOM.progressText = document.getElementById('progress-text');
    DOM.progressStatus = document.getElementById('progress-status');
    DOM.recentFindings = document.getElementById('recent-findings');
    DOM.btnViewAll = document.getElementById('btn-view-all');

    // Severity counts
    DOM.countCritical = document.getElementById('count-critical');
    DOM.countHigh = document.getElementById('count-high');
    DOM.countMedium = document.getElementById('count-medium');
    DOM.countLow = document.getElementById('count-low');
    DOM.countInfo = document.getElementById('count-info');
    DOM.findingsCount = document.getElementById('findings-count');

    // Status
    DOM.scanStatus = document.getElementById('scan-status');
    DOM.statusMessage = document.getElementById('status-message');
    DOM.appVersion = document.getElementById('app-version');

    // Filters
    DOM.filterSeverity = document.getElementById('filter-severity');
    DOM.filterCategory = document.getElementById('filter-category');
    DOM.allFindings = document.getElementById('all-findings');

    // Reports
    DOM.btnGenerateReport = document.getElementById('btn-generate-report');

    // Modals
    DOM.modalAbout = document.getElementById('modal-about');
    DOM.aboutVersion = document.getElementById('about-version');
}

/**
 * Setup event listeners
 */
function setupEventListeners() {
    // Navigation clicks
    DOM.navItems.forEach(item => {
        item.addEventListener('click', () => {
            const page = item.dataset.page;
            navigateToPage(page);
        });
    });

    // Scan button
    DOM.btnScan.addEventListener('click', handleScanClick);

    // Enter key in URL input
    DOM.targetUrl.addEventListener('keypress', (e) => {
        if (e.key === 'Enter') {
            handleScanClick();
        }
    });

    // View all findings
    DOM.btnViewAll.addEventListener('click', () => {
        navigateToPage('findings');
    });

    // Filter changes
    DOM.filterSeverity.addEventListener('change', filterFindings);
    DOM.filterCategory.addEventListener('change', filterFindings);

    // Generate report
    DOM.btnGenerateReport.addEventListener('click', handleGenerateReport);

    // Modal close buttons
    document.querySelectorAll('[data-close-modal]').forEach(btn => {
        btn.addEventListener('click', () => {
            closeAllModals();
        });
    });

    // Close modal on backdrop click
    document.querySelectorAll('.modal').forEach(modal => {
        modal.addEventListener('click', (e) => {
            if (e.target === modal) {
                closeAllModals();
            }
        });
    });

    // Keyboard shortcuts
    document.addEventListener('keydown', handleKeyboardShortcuts);
}

/**
 * Handle keyboard shortcuts
 * @param {KeyboardEvent} e - Keyboard event
 */
function handleKeyboardShortcuts(e) {
    // Escape to close modals
    if (e.key === 'Escape') {
        closeAllModals();
        return;
    }

    // Don't trigger shortcuts when typing in input fields
    if (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA') {
        return;
    }

    // F5 - Start/Stop scan
    if (e.key === 'F5') {
        e.preventDefault();
        handleScanClick();
        return;
    }

    // Ctrl+E - Export report
    if (e.ctrlKey && e.key === 'e') {
        e.preventDefault();
        navigateToPage('reports');
        return;
    }

    // Ctrl+N - New analysis
    if (e.ctrlKey && e.key === 'n') {
        e.preventDefault();
        navigateToPage('dashboard');
        DOM.targetUrl.value = '';
        DOM.targetUrl.focus();
        return;
    }

    // Number keys 1-9 for navigation
    if (!e.ctrlKey && !e.altKey && !e.shiftKey) {
        const navMap = {
            '1': 'dashboard',
            '2': 'analyze',
            '3': 'structure',
            '4': 'source',
            '5': 'console',
            '6': 'network',
            '7': 'dataflow',
            '8': 'findings',
            '9': 'reports'
        };
        if (navMap[e.key]) {
            navigateToPage(navMap[e.key]);
        }
    }
}

/**
 * Setup API event listeners
 */
function setupAPIListeners() {
    if (window.titanAPI) {
        // Menu actions
        window.titanAPI.onMenuAction((action) => {
            handleMenuAction(action);
        });

        // Analysis events
        window.titanAPI.onAnalysisProgress((data) => {
            updateProgress(data.percent, data.status);
        });

        window.titanAPI.onFindingDiscovered((finding) => {
            addFinding(finding);
        });

        window.titanAPI.onAnalysisComplete((results) => {
            handleAnalysisComplete(results);
        });
    }
}

/**
 * Load application info
 */
async function loadAppInfo() {
    if (window.titanAPI) {
        try {
            const version = await window.titanAPI.getAppVersion();
            DOM.appVersion.textContent = `v${version}`;
            DOM.aboutVersion.textContent = `Version ${version}`;
        } catch (err) {
            console.error('Failed to load app version:', err);
        }
    }
}

/**
 * Navigate to a specific page
 * @param {string} pageId - The page ID to navigate to
 */
function navigateToPage(pageId) {
    // Update navigation
    DOM.navItems.forEach(item => {
        item.classList.toggle('active', item.dataset.page === pageId);
    });

    // Update pages
    DOM.pages.forEach(page => {
        page.classList.toggle('active', page.id === `page-${pageId}`);
    });

    // Update title
    const pageTitles = {
        'dashboard': 'Dashboard',
        'analyze': 'Live Analysis',
        'structure': 'Website Structure',
        'source': 'Source Code Inspection',
        'console': 'Console Output',
        'network': 'Network Traffic',
        'dataflow': 'Data Flow Analysis',
        'findings': 'All Findings',
        'reports': 'Reports'
    };
    DOM.pageTitle.textContent = pageTitles[pageId] || 'Dashboard';

    // Update state
    AppState.currentPage = pageId;

    // Update status
    setStatus(`Viewing ${pageTitles[pageId]}`);

    // Manage BrowserView visibility
    if (window.titanAPI) {
        if (pageId === 'analyze') {
            window.titanAPI.setViewVisibility(true).catch(() => { });
        } else {
            window.titanAPI.setViewVisibility(false).catch(() => { });
        }
    }
}

/**
 * Handle scan button click
 */
function handleScanClick() {
    const url = DOM.targetUrl.value.trim();

    if (!url) {
        showNotification('Please enter a target URL', 'warning');
        DOM.targetUrl.focus();
        return;
    }

    if (!isValidUrl(url)) {
        showNotification('Please enter a valid URL (e.g., https://example.com)', 'error');
        DOM.targetUrl.focus();
        return;
    }

    if (AppState.isScanning) {
        stopScan();
    } else {
        startScan(url);
    }
}

/**
 * Validate URL format
 * @param {string} url - URL to validate
 * @returns {boolean}
 */
function isValidUrl(url) {
    try {
        new URL(url);
        return url.startsWith('http://') || url.startsWith('https://');
    } catch {
        return false;
    }
}

/**
 * Start a scan
 * @param {string} url - Target URL
 */
async function startScan(url) {
    AppState.isScanning = true;
    AppState.targetUrl = url;
    AppState.findings = [];
    resetSeverityCounts();

    // Update UI
    DOM.btnScan.innerHTML = '<span class="btn-icon">⏹</span> Stop Scan';
    DOM.progressCard.style.display = 'block';
    updateScanStatus('scanning', 'Scanning...');
    setStatus(`Scanning ${url}`);

    // Clear previous findings
    DOM.recentFindings.innerHTML = '';

    // Start real analysis via IPC
    if (window.titanAPI) {
        try {
            updateScanStatus('scanning', 'Initializing engine...');
            const result = await window.titanAPI.startAnalysis(url);

            if (!result.success) {
                showNotification(`Analysis failed: ${result.error}`, 'error');
                stopScan();
            }
        } catch (error) {
            console.error('Analysis error:', error);
            showNotification(`Failed to start analysis: ${error.message}`, 'error');
            stopScan();
        }
    } else {
        console.warn('titanAPI not available, running simulation');
        simulateScan();
    }
}

/**
 * Stop the running scan
 */
function stopScan() {
    AppState.isScanning = false;

    // Update UI
    DOM.btnScan.innerHTML = '<span class="btn-icon">▶</span> Start Scan';
    updateScanStatus('ready', 'Ready');
    setStatus('Scan stopped');

    if (window.titanAPI) {
        window.titanAPI.stopAnalysis();
    }
}

/**
 * Simulate a scan (placeholder for real analysis)
 */
function simulateScan() {
    let progress = 0;
    const stages = [
        'Discovering site structure...',
        'Analyzing client-side source code...',
        'Inspecting JavaScript resources...',
        'Monitoring console output...',
        'Capturing network traffic...',
        'Analyzing data flows...',
        'Identifying vulnerabilities...',
        'Generating findings report...'
    ];

    const interval = setInterval(() => {
        if (!AppState.isScanning) {
            clearInterval(interval);
            return;
        }

        progress += Math.random() * 15;
        if (progress > 100) progress = 100;

        const stageIndex = Math.min(Math.floor((progress / 100) * stages.length), stages.length - 1);
        updateProgress(progress, stages[stageIndex]);

        // Simulate finding discoveries
        if (Math.random() > 0.7 && progress < 90) {
            addRandomFinding();
        }

        if (progress >= 100) {
            clearInterval(interval);
            handleAnalysisComplete({
                success: true,
                totalFindings: AppState.findings.length
            });
        }
    }, 500);
}

/**
 * Update progress display
 * @param {number} percent - Progress percentage
 * @param {string} status - Status message
 */
function updateProgress(percent, status) {
    const roundedPercent = Math.round(percent);
    DOM.progressFill.style.width = `${roundedPercent}%`;
    DOM.progressText.textContent = `${roundedPercent}%`;
    DOM.progressStatus.textContent = status;
    AppState.scanProgress = roundedPercent;
}

/**
 * Handle analysis completion
 * @param {Object} results - Analysis results
 */
function handleAnalysisComplete(results) {
    AppState.isScanning = false;

    // Update UI
    DOM.btnScan.innerHTML = '<span class="btn-icon">▶</span> Start Scan';
    updateProgress(100, 'Analysis complete');
    updateScanStatus('ready', 'Complete');
    setStatus(`Scan complete - ${AppState.findings.length} findings`);

    showNotification(`Analysis complete! Found ${AppState.findings.length} potential issues.`, 'success');
}

/**
 * Add a finding to the results
 * @param {Object} finding - Finding object
 */
function addFinding(finding) {
    AppState.findings.push(finding);

    // Update severity count
    AppState.severityCounts[finding.severity]++;
    updateSeverityDisplay();

    // Add to recent findings list
    const findingHtml = createFindingElement(finding);

    // Remove empty state if present
    const emptyState = DOM.recentFindings.querySelector('.empty-state');
    if (emptyState) {
        emptyState.remove();
    }

    // Add finding (prepend to show most recent first)
    DOM.recentFindings.insertAdjacentHTML('afterbegin', findingHtml);

    // Keep only last 10 in recent list
    const items = DOM.recentFindings.querySelectorAll('.finding-item');
    if (items.length > 10) {
        items[items.length - 1].remove();
    }
}

/**
 * Create a finding element HTML
 * @param {Object} finding - Finding object
 * @returns {string} HTML string
 */
function createFindingElement(finding) {
    const icons = {
        critical: '🔴',
        high: '🟠',
        medium: '🟡',
        low: '🟢',
        info: '🔵'
    };

    const description = finding.description
        ? `<div class="finding-description">${escapeHtml(finding.description)}</div>`
        : '';

    return `
        <div class="finding-item ${finding.severity}" onclick="showFindingDetail('${finding.id}')" style="cursor: pointer;">
            <span class="finding-icon">${icons[finding.severity] || '⚪'}</span>
            <div class="finding-content">
                <div class="finding-header">
                    <div class="finding-title">${escapeHtml(finding.title)}</div>
                    <span class="severity-badge ${finding.severity}">${finding.severity.toUpperCase()}</span>
                </div>
                <div class="finding-location">${escapeHtml(finding.location || 'Unknown location')}</div>
                ${description}
            </div>
        </div>
    `;
}

/**
 * Show detailed view of a finding
 * @param {string} findingId - Finding ID
 */
/**
 * Show detailed view of a finding
 * @param {string} findingId - Finding ID
 */
function showFindingDetail(findingId) {
    const finding = AppState.findings.find(f => f.id === findingId);
    if (!finding) return;

    const modal = document.getElementById('modal-finding-detail');
    if (!modal) {
        createFindingDetailModal();
    }

    // Basic Info
    document.getElementById('detail-severity').textContent = finding.severity.toUpperCase();
    document.getElementById('detail-severity').className = `severity-badge ${finding.severity}`;
    document.getElementById('detail-title').textContent = finding.title;
    document.getElementById('detail-location').textContent = finding.location || 'Unknown';
    document.getElementById('detail-category').textContent = finding.category || 'General';
    document.getElementById('detail-timestamp').textContent = new Date(finding.timestamp).toLocaleString();

    // Descriptions & Details
    document.getElementById('detail-description').textContent = finding.description || 'No description available.';
    document.getElementById('detail-impact').textContent = finding.impact || 'Impact analysis not available.';

    // Remediation can be text or simple HTML
    const remEl = document.getElementById('detail-remediation');
    if (finding.remediation) {
        remEl.innerHTML = finding.remediation.replace(/\n/g, '<br>');
    } else {
        remEl.textContent = 'No specific remediation available.';
    }

    // References
    const refContainer = document.getElementById('detail-references');
    if (finding.references && finding.references.length > 0) {
        refContainer.innerHTML = finding.references.map(ref =>
            `<li><a href="#" onclick="window.titanAPI.openExternal('${ref}'); return false;">${ref}</a></li>`
        ).join('');
        document.getElementById('detail-references-section').style.display = 'block';
    } else {
        document.getElementById('detail-references-section').style.display = 'none';
    }

    showModal('modal-finding-detail');
}

/**
 * Create finding detail modal if not exists
 */
function createFindingDetailModal() {
    const modalHtml = `
        <div id="modal-finding-detail" class="modal">
            <div class="modal-content" style="max-width: 700px;">
                <div class="modal-header">
                    <h3>🔍 Finding Details</h3>
                    <button class="btn-icon" data-close-modal>✕</button>
                </div>
                <div class="modal-body">
                    <div style="margin-bottom: 20px;">
                        <span id="detail-severity" class="severity-badge">MEDIUM</span>
                        <h4 id="detail-title" style="margin: 10px 0 5px 0; font-size: 1.2rem;">Finding Title</h4>
                    </div>
                    
                    <div class="detail-grid" style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-bottom: 20px; font-size: 0.9rem; color: var(--text-secondary);">
                        <div><strong>Location:</strong> <span id="detail-location">-</span></div>
                        <div><strong>Category:</strong> <span id="detail-category">-</span></div>
                        <div><strong>Discovered:</strong> <span id="detail-timestamp">-</span></div>
                    </div>

                    <div style="background: var(--bg-tertiary); padding: 15px; border-radius: 8px; margin-bottom: 15px;">
                        <strong style="color: var(--color-accent-primary);">Description</strong>
                        <p id="detail-description" style="margin: 5px 0 0 0; line-height: 1.5;">-</p>
                    </div>

                    <div style="background: rgba(239, 68, 68, 0.1); padding: 15px; border-radius: 8px; margin-bottom: 15px; border-left: 3px solid #ef4444;">
                        <strong style="color: #ef4444;">Impact Analysis</strong>
                        <p id="detail-impact" style="margin: 5px 0 0 0; line-height: 1.5;">-</p>
                    </div>

                    <div style="background: rgba(34, 197, 94, 0.1); padding: 15px; border-radius: 8px; margin-bottom: 15px; border-left: 3px solid #22c55e;">
                        <strong style="color: #22c55e;">Remediation & Fix</strong>
                        <p id="detail-remediation" style="margin: 5px 0 0 0; line-height: 1.5;">-</p>
                    </div>

                    <div id="detail-references-section" style="margin-top: 15px;">
                        <strong>References</strong>
                        <ul id="detail-references" style="margin: 5px 0 0 0; padding-left: 20px; color: var(--color-accent-secondary);">
                        </ul>
                    </div>
                </div>
                <div class="modal-footer">
                    <button class="btn btn-secondary" data-close-modal>Close</button>
                </div>
            </div>
        </div>
    `;
    document.body.insertAdjacentHTML('beforeend', modalHtml);

    // Add close handlers
    const modal = document.getElementById('modal-finding-detail');
    modal.querySelectorAll('[data-close-modal]').forEach(btn => {
        btn.addEventListener('click', () => closeAllModals());
    });
    modal.addEventListener('click', (e) => {
        if (e.target === modal) closeAllModals();
    });
}

/**
 * Add a random finding (for demo purposes)
 */
function addRandomFinding() {
    const sampleFindings = [
        {
            severity: 'critical',
            title: 'Hardcoded AWS Access Key detected',
            location: 'config.js:42',
            category: 'source',
            description: 'AWS credentials found in client-side code. Attackers can use these to access cloud resources.'
        },
        {
            severity: 'critical',
            title: 'Database connection string exposed',
            location: 'api/db.js:15',
            category: 'source',
            description: 'MongoDB connection string with credentials found in JavaScript bundle.'
        },
        {
            severity: 'high',
            title: 'Missing Content-Security-Policy header',
            location: 'HTTP Response Headers',
            category: 'config',
            description: 'CSP header not set. Application is vulnerable to XSS attacks.'
        },
        {
            severity: 'high',
            title: 'Sensitive data logged to console',
            location: 'auth/login.js:156',
            category: 'console',
            description: 'User credentials being logged to browser console in production.'
        },
        {
            severity: 'high',
            title: 'JWT token stored in localStorage',
            location: 'utils/auth.js:89',
            category: 'source',
            description: 'Authentication tokens in localStorage are vulnerable to XSS attacks.'
        },
        {
            severity: 'medium',
            title: 'jQuery 2.1.4 with known XSS vulnerability',
            location: 'vendor/jquery-2.1.4.min.js',
            category: 'source',
            description: 'CVE-2020-11022: jQuery before 3.5.0 has XSS vulnerability in html() method.'
        },
        {
            severity: 'medium',
            title: 'API request over HTTP (non-HTTPS)',
            location: 'http://api.example.com/users',
            category: 'network',
            description: 'Sensitive data transmitted over unencrypted connection.'
        },
        {
            severity: 'medium',
            title: 'Cookie missing Secure flag',
            location: 'Set-Cookie: session=...',
            category: 'network',
            description: 'Session cookie can be transmitted over HTTP, enabling interception.'
        },
        {
            severity: 'low',
            title: 'Debug comments in production code',
            location: 'utils/helpers.js:23',
            category: 'source',
            description: 'TODO and FIXME comments may reveal security concerns to attackers.'
        },
        {
            severity: 'low',
            title: 'Missing X-Frame-Options header',
            location: 'HTTP Response Headers',
            category: 'config',
            description: 'Page can be embedded in iframes, potential clickjacking risk.'
        },
        {
            severity: 'low',
            title: 'console.log statements in production',
            location: 'Multiple files (12 occurrences)',
            category: 'source',
            description: 'Debug statements may expose internal application state.'
        },
        {
            severity: 'info',
            title: 'Third-party analytics script detected',
            location: 'https://analytics.example.com/track.js',
            category: 'network',
            description: 'External script loaded from third-party domain.'
        },
        {
            severity: 'info',
            title: 'Form without autocomplete attribute',
            location: 'login.html:89',
            category: 'source',
            description: 'Password field may allow browser to store credentials.'
        },
        {
            severity: 'info',
            title: 'Server version disclosed',
            location: 'Server: nginx/1.18.0',
            category: 'config',
            description: 'Server header reveals software version, aiding reconnaissance.'
        }
    ];

    const finding = sampleFindings[Math.floor(Math.random() * sampleFindings.length)];
    finding.id = `finding-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`;
    finding.timestamp = new Date().toISOString();

    addFinding(finding);
}

/**
 * Update severity count display
 */
function updateSeverityDisplay() {
    DOM.countCritical.textContent = AppState.severityCounts.critical;
    DOM.countHigh.textContent = AppState.severityCounts.high;
    DOM.countMedium.textContent = AppState.severityCounts.medium;
    DOM.countLow.textContent = AppState.severityCounts.low;
    DOM.countInfo.textContent = AppState.severityCounts.info;

    const total = Object.values(AppState.severityCounts).reduce((a, b) => a + b, 0);
    DOM.findingsCount.textContent = total;
    DOM.findingsCount.style.display = total > 0 ? 'inline' : 'none';
}

/**
 * Reset severity counts
 */
function resetSeverityCounts() {
    AppState.severityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    updateSeverityDisplay();
}

/**
 * Filter findings based on selected filters
 */
function filterFindings() {
    const severity = DOM.filterSeverity.value;
    const category = DOM.filterCategory.value;

    const filtered = AppState.findings.filter(finding => {
        const matchSeverity = severity === 'all' || finding.severity === severity;
        const matchCategory = category === 'all' || finding.category === category;
        return matchSeverity && matchCategory;
    });

    renderAllFindings(filtered);
}

/**
 * Render all findings list
 * @param {Array} findings - Findings to render
 */
function renderAllFindings(findings) {
    if (findings.length === 0) {
        DOM.allFindings.innerHTML = `
            <div class="empty-state">
                <span class="empty-icon">⚠️</span>
                <p>No findings match the current filters.</p>
            </div>
        `;
        return;
    }

    DOM.allFindings.innerHTML = findings.map(f => createFindingElement(f)).join('');
}

/**
 * Update scan status indicator
 * @param {string} status - Status type (ready, scanning, error)
 * @param {string} text - Status text
 */
function updateScanStatus(status, text) {
    const indicator = DOM.scanStatus.querySelector('.status-indicator');
    const textEl = DOM.scanStatus.querySelector('.status-text');

    indicator.className = `status-indicator status-${status}`;
    textEl.textContent = text;
}

/**
 * Set status bar message
 * @param {string} message - Status message
 */
function setStatus(message) {
    DOM.statusMessage.textContent = message;
}

/**
 * Show a notification
 * @param {string} message - Notification message
 * @param {string} type - Notification type (success, warning, error, info)
 */
function showNotification(message, type = 'info') {
    console.log(`[${type.toUpperCase()}] ${message}`);
    setStatus(message);

    // Create toast container if it doesn't exist
    let toastContainer = document.getElementById('toast-container');
    if (!toastContainer) {
        toastContainer = document.createElement('div');
        toastContainer.id = 'toast-container';
        toastContainer.style.cssText = `
            position: fixed;
            top: 20px;
            right: 20px;
            z-index: 9999;
            display: flex;
            flex-direction: column;
            gap: 10px;
        `;
        document.body.appendChild(toastContainer);
    }

    // Create toast element
    const toast = document.createElement('div');
    const icons = {
        success: '✅',
        warning: '⚠️',
        error: '❌',
        info: 'ℹ️'
    };
    const colors = {
        success: '#22c55e',
        warning: '#eab308',
        error: '#ef4444',
        info: '#3b82f6'
    };

    toast.style.cssText = `
        display: flex;
        align-items: center;
        gap: 10px;
        padding: 12px 20px;
        background: linear-gradient(135deg, #1a2235, #151b2b);
        border-left: 4px solid ${colors[type] || colors.info};
        border-radius: 8px;
        color: #e4e8f0;
        font-size: 14px;
        box-shadow: 0 4px 20px rgba(0, 0, 0, 0.4);
        transform: translateX(120%);
        transition: transform 0.3s ease;
        max-width: 350px;
    `;

    toast.innerHTML = `
        <span style="font-size: 18px;">${icons[type] || icons.info}</span>
        <span>${message}</span>
    `;

    toastContainer.appendChild(toast);

    // Animate in
    setTimeout(() => {
        toast.style.transform = 'translateX(0)';
    }, 10);

    // Remove after 4 seconds
    setTimeout(() => {
        toast.style.transform = 'translateX(120%)';
        setTimeout(() => {
            toast.remove();
        }, 300);
    }, 4000);
}

/**
 * Handle menu actions
 * @param {string} action - Menu action
 */
function handleMenuAction(action) {
    switch (action) {
        case 'new-analysis':
            navigateToPage('dashboard');
            DOM.targetUrl.value = '';
            DOM.targetUrl.focus();
            break;
        case 'start-scan':
            handleScanClick();
            break;
        case 'stop-scan':
            if (AppState.isScanning) stopScan();
            break;
        case 'clear-results':
            clearResults();
            break;
        case 'export-report':
            navigateToPage('reports');
            break;
        case 'show-about':
            showModal('modal-about');
            break;
        default:
            console.log('Unknown menu action:', action);
    }
}

/**
 * Clear all results
 */
function clearResults() {
    AppState.findings = [];
    resetSeverityCounts();
    DOM.recentFindings.innerHTML = `
        <div class="empty-state">
            <span class="empty-icon">🔍</span>
            <p>No findings yet. Start a scan to analyze a target.</p>
        </div>
    `;
    DOM.progressCard.style.display = 'none';
    updateProgress(0, 'Initializing...');
    setStatus('Results cleared');
}

/**
 * Handle report generation
 */
function handleGenerateReport() {
    if (AppState.findings.length === 0) {
        showNotification('No findings to include in report. Run a scan first.', 'warning');
        return;
    }

    const format = document.querySelector('input[name="report-format"]:checked').value;
    showNotification(`Generating ${format.toUpperCase()} report...`, 'info');

    // Generate report data
    const reportData = {
        generatedAt: new Date().toISOString(),
        target: AppState.targetUrl,
        summary: {
            total: AppState.findings.length,
            bySeverity: { ...AppState.severityCounts }
        },
        findings: AppState.findings
    };

    try {
        if (format === 'json') {
            downloadFile(
                JSON.stringify(reportData, null, 2),
                `titan-report-${Date.now()}.json`,
                'application/json'
            );
            showNotification('JSON report downloaded successfully!', 'success');
        } else if (format === 'html') {
            const htmlContent = generateHtmlReport(reportData);
            downloadFile(
                htmlContent,
                `titan-report-${Date.now()}.html`,
                'text/html'
            );
            showNotification('HTML report downloaded successfully!', 'success');
        } else if (format === 'pdf') {
            showNotification('PDF export requires main process. Use File > Export.', 'info');
        }
    } catch (error) {
        showNotification(`Failed to generate report: ${error.message}`, 'error');
    }
}

/**
 * Download file to user's downloads folder
 * @param {string} content - File content
 * @param {string} filename - Filename
 * @param {string} mimeType - MIME type
 */
function downloadFile(content, filename, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
}

/**
 * Generate HTML report
 * @param {Object} data - Report data
 * @returns {string} HTML content
 */
function generateHtmlReport(data) {
    const severityColors = {
        critical: '#ef4444',
        high: '#f97316',
        medium: '#eab308',
        low: '#22c55e',
        info: '#06b6d4'
    };

    return `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>TITAN-Web Analyser Report</title>
    <style>
        body { font-family: 'Segoe UI', sans-serif; background: #0a0e17; color: #e4e8f0; padding: 40px; margin: 0; }
        .container { max-width: 900px; margin: 0 auto; }
        h1 { color: #60a5fa; border-bottom: 2px solid #3b82f6; padding-bottom: 10px; }
        h2 { color: #8892a6; margin-top: 30px; }
        .summary { display: flex; gap: 15px; margin: 20px 0; flex-wrap: wrap; }
        .stat { background: #1a2235; padding: 15px 25px; border-radius: 8px; text-align: center; }
        .stat-count { font-size: 28px; font-weight: bold; }
        .stat-label { font-size: 12px; color: #8892a6; }
        .finding { background: #1a2235; margin: 10px 0; padding: 15px; border-radius: 8px; border-left: 4px solid #3b82f6; }
        .finding-title { font-weight: bold; margin-bottom: 5px; }
        .finding-meta { font-size: 12px; color: #8892a6; }
        .badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 10px; font-weight: bold; }
        .footer { margin-top: 40px; text-align: center; color: #5a6478; font-size: 12px; }
    </style>
</head>
<body>
    <div class="container">
        <h1>🛡️ TITAN-Web Analyser Security Report</h1>
        <p><strong>Target:</strong> ${escapeHtml(data.target || 'N/A')}</p>
        <p><strong>Generated:</strong> ${new Date(data.generatedAt).toLocaleString()}</p>
        
        <h2>Summary</h2>
        <div class="summary">
            ${Object.entries(data.summary.bySeverity).map(([severity, count]) => `
                <div class="stat">
                    <div class="stat-count" style="color: ${severityColors[severity]}">${count}</div>
                    <div class="stat-label">${severity.toUpperCase()}</div>
                </div>
            `).join('')}
        </div>
        
        <h2>Findings (${data.findings.length})</h2>
        ${data.findings.map(f => `
            <div class="finding" style="border-left-color: ${severityColors[f.severity]}">
                <div class="finding-title">
                    <span class="badge" style="background: ${severityColors[f.severity]}; color: white;">${f.severity.toUpperCase()}</span>
                    ${escapeHtml(f.title)}
                </div>
                <div class="finding-meta">
                    📍 ${escapeHtml(f.location || 'Unknown')} | 📁 ${escapeHtml(f.category || 'General')}
                </div>
                ${f.description ? `<p style="margin-top: 10px; font-size: 13px;">${escapeHtml(f.description)}</p>` : ''}
            </div>
        `).join('')}
        
        <div class="footer">
            <p>Report generated by TITAN-Web Analyser</p>
            <p>⚠️ For Authorized Use Only</p>
        </div>
    </div>
</body>
</html>`;
}

/**
 * Show a modal
 * @param {string} modalId - Modal element ID
 */
function showModal(modalId) {
    const modal = document.getElementById(modalId);
    if (modal) {
        modal.classList.add('active');
    }
}

/**
 * Close all open modals
 */
function closeAllModals() {
    document.querySelectorAll('.modal').forEach(modal => {
        modal.classList.remove('active');
    });
}

/**
 * Escape HTML to prevent XSS
 * @param {string} text - Text to escape
 * @returns {string} Escaped text
 */
function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

// Initialize app when DOM is ready
document.addEventListener('DOMContentLoaded', initializeApp);
