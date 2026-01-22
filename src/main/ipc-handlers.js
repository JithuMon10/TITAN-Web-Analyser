/**
 * TITAN-Web Analyser - IPC Handlers
 * Handles communication between main process and renderer
 */

const { ipcMain, BrowserView, session } = require('electron');
const AnalysisEngine = require('../analysis/analysis-engine');

/**
 * IPC Handler Manager
 * Sets up all IPC communication channels
 */
class IPCHandlers {
    constructor(mainWindow) {
        this.mainWindow = mainWindow;
        this.analysisEngine = new AnalysisEngine();
        this.browserView = null;
        this.setupHandlers();
        this.setupAnalysisCallbacks();
    }

    /**
     * Setup IPC handlers
     */
    setupHandlers() {
        // Analysis control
        ipcMain.handle('start-analysis', this.handleStartAnalysis.bind(this));
        ipcMain.handle('stop-analysis', this.handleStopAnalysis.bind(this));
        ipcMain.handle('get-analysis-status', this.handleGetStatus.bind(this));

        // Results
        ipcMain.handle('get-findings', this.handleGetFindings.bind(this));
        ipcMain.handle('get-findings-by-category', this.handleGetFindingsByCategory.bind(this));
        ipcMain.handle('get-results', this.handleGetResults.bind(this));

        // Reports
        ipcMain.handle('export-report', this.handleExportReport.bind(this));

        // Browser control
        ipcMain.handle('navigate-browser', this.handleNavigateBrowser.bind(this));
        ipcMain.handle('refresh-browser', this.handleRefreshBrowser.bind(this));
        ipcMain.handle('set-view-visibility', this.handleSetViewVisibility.bind(this));
    }

    /**
     * Setup analysis engine callbacks
     */
    setupAnalysisCallbacks() {
        this.analysisEngine.setCallbacks({
            onProgress: (data) => {
                this.sendToRenderer('analysis-progress', data);
            },
            onFinding: (finding) => {
                this.sendToRenderer('finding-discovered', finding);
            },
            onComplete: (results) => {
                this.sendToRenderer('analysis-complete', results);
            },
            onError: (error) => {
                this.sendToRenderer('analysis-error', { message: error.message });
            }
        });
    }

    /**
     * Send message to renderer process
     * @param {string} channel - Channel name
     * @param {*} data - Data to send
     */
    sendToRenderer(channel, data) {
        if (this.mainWindow && !this.mainWindow.isDestroyed()) {
            this.mainWindow.webContents.send(channel, data);
        }
    }

    /**
     * Handle start analysis request
     * @param {Object} event - IPC event
     * @param {string} url - Target URL
     * @param {Object} options - Analysis options
     */
    async handleStartAnalysis(event, url, options = {}) {
        try {
            // Validate URL
            const validatedUrl = this.validateUrl(url);

            // Setup network interception
            this.setupNetworkInterception();

            // Create browser view for target
            await this.createBrowserView(validatedUrl);

            // Start analysis
            await this.analysisEngine.startAnalysis(validatedUrl, options);

            return { success: true, url: validatedUrl };
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    /**
     * Handle stop analysis request
     */
    async handleStopAnalysis() {
        this.analysisEngine.stopAnalysis();
        this.removeBrowserView();
        return { success: true };
    }

    /**
     * Handle get status request
     */
    async handleGetStatus() {
        return this.analysisEngine.getStatus();
    }

    /**
     * Handle get findings request
     */
    async handleGetFindings() {
        return this.analysisEngine.getResults().vulnerabilities.findings;
    }

    /**
     * Handle get findings by category request
     * @param {Object} event - IPC event
     * @param {string} category - Category to filter
     */
    async handleGetFindingsByCategory(event, category) {
        return this.analysisEngine.getFindingsByCategory(category);
    }

    /**
     * Handle get results request
     */
    async handleGetResults() {
        return this.analysisEngine.getResults();
    }

    /**
     * Handle export report request
     * @param {Object} event - IPC event
     * @param {string} format - Export format
     * @param {string} path - Export path
     */
    async handleExportReport(event, format, path) {
        try {
            const content = this.analysisEngine.exportResults(format);

            // If path provided, write to file
            if (path) {
                const fs = require('fs').promises;
                await fs.writeFile(path, content, 'utf8');
                return { success: true, path };
            }

            return { success: true, content };
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    /**
     * Handle browser navigation
     * @param {Object} event - IPC event
     * @param {string} url - URL to navigate
     */
    async handleNavigateBrowser(event, url) {
        if (this.browserView) {
            this.browserView.webContents.loadURL(url);
            return { success: true };
        }
        return { success: false, error: 'No browser view' };
    }

    /**
     * Handle browser refresh
     */
    async handleRefreshBrowser() {
        if (this.browserView) {
            this.browserView.webContents.reload();
            return { success: true };
        }
        return { success: false, error: 'No browser view' };
    }

    /**
     * Handle set view visibility
     * @param {Object} event - IPC event
     * @param {boolean} visible - Whether view should be visible
     */
    async handleSetViewVisibility(event, visible) {
        if (!this.browserView) return { success: false, error: 'No browser view' };

        if (visible) {
            this.mainWindow.setBrowserView(this.browserView);
        } else {
            this.mainWindow.setBrowserView(null);
        }
        return { success: true };
    }

    /**
     * Validate and normalize URL
     * @param {string} url - URL to validate
     * @returns {string} Validated URL
     */
    validateUrl(url) {
        let validatedUrl = url.trim();

        // Add protocol if missing
        if (!validatedUrl.startsWith('http://') && !validatedUrl.startsWith('https://')) {
            validatedUrl = 'https://' + validatedUrl;
        }

        // Validate URL format
        const urlObj = new URL(validatedUrl);
        return urlObj.href;
    }

    /**
     * Setup network request interception
     */
    setupNetworkInterception() {
        const ses = session.defaultSession;

        // Intercept requests
        ses.webRequest.onBeforeRequest((details, callback) => {
            // Record request
            const requestData = {
                url: details.url,
                method: details.method,
                type: details.resourceType,
                timestamp: Date.now()
            };

            this.analysisEngine.processNetworkRequest(requestData);

            callback({ cancel: false });
        });

        // Intercept responses
        ses.webRequest.onHeadersReceived((details, callback) => {
            // Record response headers
            const responseData = {
                status: details.statusCode,
                headers: details.responseHeaders
            };

            // Note: Full response body capture requires additional setup

            callback({ cancel: false });
        });
    }

    /**
     * Create browser view for target website
     * @param {string} url - Target URL
     */
    async createBrowserView(url) {
        // Remove existing view
        this.removeBrowserView();

        // Create new view
        this.browserView = new BrowserView({
            webPreferences: {
                nodeIntegration: false,
                contextIsolation: true,
                sandbox: true
            }
        });

        // Add to main window
        this.mainWindow.setBrowserView(this.browserView);

        // Set bounds (will be adjusted by renderer)
        const bounds = this.mainWindow.getBounds();
        this.browserView.setBounds({
            x: 220, // Sidebar width
            y: 150, // Header + toolbar
            width: bounds.width - 250,
            height: bounds.height - 200
        });

        // Setup console interception
        this.browserView.webContents.on('console-message', (event, level, message, line, sourceId) => {
            const levelMap = { 0: 'log', 1: 'warn', 2: 'error', 3: 'info' };
            this.analysisEngine.processConsoleEntry({
                level: levelMap[level] || 'log',
                message,
                lineNumber: line,
                source: sourceId
            });
        });

        // Navigate to target
        await this.browserView.webContents.loadURL(url);

        // Get page content for analysis
        const html = await this.browserView.webContents.executeJavaScript(
            'document.documentElement.outerHTML'
        );
        this.analysisEngine.processHtmlContent(html, url);
    }

    /**
     * Remove browser view
     */
    removeBrowserView() {
        if (this.browserView) {
            this.mainWindow.removeBrowserView(this.browserView);
            this.browserView = null;
        }
    }

    /**
     * Cleanup handlers
     */
    cleanup() {
        this.removeBrowserView();
        ipcMain.removeAllListeners('start-analysis');
        ipcMain.removeAllListeners('stop-analysis');
        ipcMain.removeAllListeners('get-analysis-status');
        ipcMain.removeAllListeners('get-findings');
        ipcMain.removeAllListeners('export-report');
    }
}

module.exports = IPCHandlers;
