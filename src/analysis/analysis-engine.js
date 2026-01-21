/**
 * TITAN-Web Analyser - Analysis Engine
 * Central coordinator for all analysis modules
 */

const StructureDiscovery = require('./structure-discovery');
const SourceInspector = require('./source-inspector');
const ConsoleAnalyzer = require('./console-analyzer');
const NetworkAnalyzer = require('./network-analyzer');
const DataFlowAnalyzer = require('./data-flow-analyzer');
const VulnerabilityDetector = require('./vulnerability-detector');

/**
 * Analysis Engine
 * Coordinates all analysis modules and provides unified interface
 */
class AnalysisEngine {
    constructor() {
        // Initialize all analysis modules
        this.structureDiscovery = new StructureDiscovery();
        this.sourceInspector = new SourceInspector();
        this.consoleAnalyzer = new ConsoleAnalyzer();
        this.networkAnalyzer = new NetworkAnalyzer();
        this.dataFlowAnalyzer = new DataFlowAnalyzer();
        this.vulnerabilityDetector = new VulnerabilityDetector();

        this.targetUrl = '';
        this.isRunning = false;
        this.progress = 0;
        this.status = 'idle';
        this.startTime = null;
        this.endTime = null;

        // Event callbacks
        this.callbacks = {
            onProgress: null,
            onFinding: null,
            onComplete: null,
            onError: null
        };
    }

    /**
     * Set event callbacks
     * @param {Object} callbacks - Callback functions
     */
    setCallbacks(callbacks) {
        this.callbacks = { ...this.callbacks, ...callbacks };
    }

    /**
     * Start analysis on target URL
     * @param {string} url - Target URL
     * @param {Object} options - Analysis options
     */
    async startAnalysis(url, options = {}) {
        if (this.isRunning) {
            throw new Error('Analysis already in progress');
        }

        this.targetUrl = url;
        this.isRunning = true;
        this.progress = 0;
        this.status = 'initializing';
        this.startTime = new Date();
        this.endTime = null;

        // Reset all modules
        this.structureDiscovery.initialize(url, options);
        this.sourceInspector.reset();
        this.consoleAnalyzer.reset();
        this.networkAnalyzer.initialize(url);
        this.dataFlowAnalyzer.reset();
        this.vulnerabilityDetector.reset();

        try {
            await this.runAnalysisPipeline(options);
        } catch (error) {
            this.handleError(error);
        }
    }

    /**
     * Run the analysis pipeline
     * @param {Object} options - Analysis options
     */
    async runAnalysisPipeline(options) {
        // Stage 1: Structure Discovery (0-20%)
        this.updateProgress(5, 'Discovering site structure...');
        // Structure discovery happens as pages are fetched

        // Stage 2: Source Code Analysis (20-40%)
        this.updateProgress(25, 'Analyzing client-side source code...');
        // Source inspection happens when content is received

        // Stage 3: Console Monitoring (40-50%)
        this.updateProgress(45, 'Monitoring console output...');
        // Console analysis is event-driven

        // Stage 4: Network Analysis (50-70%)
        this.updateProgress(55, 'Capturing network traffic...');
        // Network analysis happens as requests are made

        // Stage 5: Data Flow Analysis (70-85%)
        this.updateProgress(75, 'Analyzing data flows...');
        // Data flow analysis happens on API responses

        // Stage 6: Vulnerability Correlation (85-95%)
        this.updateProgress(90, 'Correlating vulnerabilities...');
        this.aggregateAllFindings();

        // Stage 7: Complete (100%)
        this.updateProgress(100, 'Analysis complete');
        this.completeAnalysis();
    }

    /**
     * Process HTML content from a page
     * @param {string} html - HTML content
     * @param {string} pageUrl - Page URL
     */
    processHtmlContent(html, pageUrl) {
        // Structure discovery
        const structureData = this.structureDiscovery.processPage(pageUrl, html);

        // Source inspection
        const sourceFindings = this.sourceInspector.analyzeHtml(html, pageUrl);
        sourceFindings.forEach(finding => this.emitFinding(finding));

        return structureData;
    }

    /**
     * Process JavaScript content
     * @param {string} jsContent - JavaScript content
     * @param {string} url - Script URL
     */
    processJavaScript(jsContent, url) {
        const findings = this.sourceInspector.analyzeJavaScript(jsContent, url);
        findings.forEach(finding => this.emitFinding(finding));

        // Detect libraries for vulnerability checking
        const libraries = this.sourceInspector.detectLibraries(jsContent, url);
        return { findings, libraries };
    }

    /**
     * Process console log entry
     * @param {Object} entry - Console log entry
     */
    processConsoleEntry(entry) {
        const logEntry = this.consoleAnalyzer.addLog(entry);
        const findings = this.consoleAnalyzer.analyzeLogEntry(logEntry);
        findings.forEach(finding => this.emitFinding(finding));
        return logEntry;
    }

    /**
     * Process network request
     * @param {Object} request - Request details
     */
    processNetworkRequest(request) {
        const result = this.networkAnalyzer.recordRequest(request);
        result.findings.forEach(finding => this.emitFinding(finding));
        return result;
    }

    /**
     * Process network response
     * @param {string} requestId - Request ID
     * @param {Object} response - Response details
     */
    processNetworkResponse(requestId, response) {
        this.networkAnalyzer.recordResponse(requestId, response);

        // If response is JSON, analyze data flow
        if (response.body && this.isJsonResponse(response)) {
            const analysis = this.dataFlowAnalyzer.analyzeJsonResponse(
                response.body,
                requestId
            );
            analysis.findings?.forEach(finding => this.emitFinding(finding));
        }
    }

    /**
     * Check if response is JSON
     * @param {Object} response - Response object
     * @returns {boolean}
     */
    isJsonResponse(response) {
        const contentType = response.headers?.['content-type'] || '';
        return contentType.includes('application/json');
    }

    /**
     * Aggregate findings from all modules
     */
    aggregateAllFindings() {
        // Collect findings from all analyzers
        this.vulnerabilityDetector.addFindings(
            this.sourceInspector.getFindings(),
            'source-inspector'
        );
        this.vulnerabilityDetector.addFindings(
            this.consoleAnalyzer.getFindings(),
            'console-analyzer'
        );
        this.vulnerabilityDetector.addFindings(
            this.networkAnalyzer.getFindings(),
            'network-analyzer'
        );
        this.vulnerabilityDetector.addFindings(
            this.dataFlowAnalyzer.getFindings(),
            'data-flow-analyzer'
        );

        // Correlate related findings
        this.vulnerabilityDetector.correlateFindings();
    }

    /**
     * Update progress
     * @param {number} percent - Progress percentage
     * @param {string} status - Status message
     */
    updateProgress(percent, status) {
        this.progress = percent;
        this.status = status;

        if (this.callbacks.onProgress) {
            this.callbacks.onProgress({ percent, status });
        }
    }

    /**
     * Emit a finding
     * @param {Object} finding - Finding to emit
     */
    emitFinding(finding) {
        if (this.callbacks.onFinding) {
            this.callbacks.onFinding(finding);
        }
    }

    /**
     * Complete analysis
     */
    completeAnalysis() {
        this.isRunning = false;
        this.endTime = new Date();

        const results = this.getResults();

        if (this.callbacks.onComplete) {
            this.callbacks.onComplete(results);
        }
    }

    /**
     * Handle error
     * @param {Error} error - Error object
     */
    handleError(error) {
        this.isRunning = false;
        this.status = 'error';

        if (this.callbacks.onError) {
            this.callbacks.onError(error);
        }
    }

    /**
     * Stop analysis
     */
    stopAnalysis() {
        this.isRunning = false;
        this.status = 'stopped';
        this.endTime = new Date();
    }

    /**
     * Get current status
     * @returns {Object} Status information
     */
    getStatus() {
        return {
            isRunning: this.isRunning,
            progress: this.progress,
            status: this.status,
            targetUrl: this.targetUrl,
            duration: this.getDuration()
        };
    }

    /**
     * Get analysis duration
     * @returns {number} Duration in milliseconds
     */
    getDuration() {
        if (!this.startTime) return 0;
        const end = this.endTime || new Date();
        return end - this.startTime;
    }

    /**
     * Get complete results
     * @returns {Object} Analysis results
     */
    getResults() {
        return {
            target: this.targetUrl,
            startTime: this.startTime?.toISOString(),
            endTime: this.endTime?.toISOString(),
            duration: this.getDuration(),
            structure: this.structureDiscovery.generateSiteMap(),
            statistics: {
                structure: this.structureDiscovery.getStatistics(),
                console: this.consoleAnalyzer.getStatistics(),
                network: this.networkAnalyzer.getStatistics(),
                dataFlow: this.dataFlowAnalyzer.getStatistics()
            },
            vulnerabilities: {
                summary: this.vulnerabilityDetector.getSummary(),
                riskScore: this.vulnerabilityDetector.getRiskScore(),
                findings: this.vulnerabilityDetector.getAllFindings()
            }
        };
    }

    /**
     * Get findings by severity
     * @param {string} severity - Severity level
     * @returns {Array} Filtered findings
     */
    getFindingsBySeverity(severity) {
        return this.vulnerabilityDetector.getFindings({ severity });
    }

    /**
     * Get findings by category
     * @param {string} category - Category name
     * @returns {Array} Filtered findings
     */
    getFindingsByCategory(category) {
        return this.vulnerabilityDetector.getFindings({ category });
    }

    /**
     * Export results in specified format
     * @param {string} format - Export format (json, html)
     * @returns {string} Exported content
     */
    exportResults(format = 'json') {
        const results = this.getResults();

        if (format === 'json') {
            return JSON.stringify(results, null, 2);
        }

        if (format === 'html') {
            return this.generateHtmlReport(results);
        }

        return JSON.stringify(results);
    }

    /**
     * Generate HTML report
     * @param {Object} results - Analysis results
     * @returns {string} HTML content
     */
    generateHtmlReport(results) {
        const { vulnerabilities, statistics, target, duration } = results;
        const { summary, riskScore } = vulnerabilities;

        return `
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>TITAN-Web Analyser Report - ${target}</title>
    <style>
        body { font-family: 'Segoe UI', sans-serif; background: #0a0e17; color: #e4e8f0; padding: 40px; }
        .container { max-width: 1200px; margin: 0 auto; }
        h1, h2, h3 { color: #60a5fa; }
        .header { border-bottom: 2px solid #3b82f6; padding-bottom: 20px; margin-bottom: 30px; }
        .summary-grid { display: grid; grid-template-columns: repeat(5, 1fr); gap: 15px; margin: 20px 0; }
        .summary-card { background: #1a2235; padding: 20px; border-radius: 8px; text-align: center; }
        .critical { border-left: 4px solid #ef4444; }
        .high { border-left: 4px solid #f97316; }
        .medium { border-left: 4px solid #eab308; }
        .low { border-left: 4px solid #22c55e; }
        .info { border-left: 4px solid #06b6d4; }
        .count { font-size: 32px; font-weight: bold; }
        .finding { background: #1a2235; margin: 10px 0; padding: 15px; border-radius: 8px; }
        .finding-title { font-weight: bold; margin-bottom: 5px; }
        .evidence { background: #0a0e17; padding: 10px; border-radius: 4px; font-family: monospace; margin-top: 10px; }
        .risk-badge { display: inline-block; padding: 10px 20px; border-radius: 20px; font-weight: bold; }
        .risk-Critical { background: #ef4444; }
        .risk-High { background: #f97316; }
        .risk-Medium { background: #eab308; }
        .risk-Low { background: #22c55e; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ TITAN-Web Analyser Security Report</h1>
            <p><strong>Target:</strong> ${target}</p>
            <p><strong>Scan Duration:</strong> ${Math.round(duration / 1000)} seconds</p>
            <p><strong>Risk Level:</strong> <span class="risk-badge risk-${riskScore.level}">${riskScore.level}</span></p>
        </div>
        
        <h2>Findings Summary</h2>
        <div class="summary-grid">
            <div class="summary-card critical"><div class="count" style="color:#ef4444">${summary.bySeverity.critical}</div>Critical</div>
            <div class="summary-card high"><div class="count" style="color:#f97316">${summary.bySeverity.high}</div>High</div>
            <div class="summary-card medium"><div class="count" style="color:#eab308">${summary.bySeverity.medium}</div>Medium</div>
            <div class="summary-card low"><div class="count" style="color:#22c55e">${summary.bySeverity.low}</div>Low</div>
            <div class="summary-card info"><div class="count" style="color:#06b6d4">${summary.bySeverity.info}</div>Info</div>
        </div>
        
        <h2>Top Findings</h2>
        ${summary.topIssues.map(f => `
            <div class="finding ${f.severity}">
                <div class="finding-title">${f.title}</div>
                <p>${f.description}</p>
                <p><strong>Location:</strong> ${f.location}</p>
                ${f.evidence ? `<div class="evidence">${f.evidence}</div>` : ''}
                ${f.remediation ? `<p><strong>Remediation:</strong> ${f.remediation}</p>` : ''}
            </div>
        `).join('')}
        
        <p style="margin-top: 40px; color: #5a6478; text-align: center;">
            Report generated by TITAN-Web Analyser • For authorized use only
        </p>
    </div>
</body>
</html>
        `;
    }
}

module.exports = AnalysisEngine;
