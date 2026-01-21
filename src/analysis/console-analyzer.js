/**
 * TITAN-Web Analyser - Console Analyzer Module
 * Monitors and analyzes browser console output for security issues
 */

/**
 * Console Analyzer
 * Captures and analyzes console logs, warnings, and errors for security concerns
 */
class ConsoleAnalyzer {
    constructor() {
        this.logs = [];
        this.findings = [];
        this.sensitivePatterns = this.initializeSensitivePatterns();
    }

    /**
     * Initialize sensitive data patterns
     * @returns {Array} Pattern definitions
     */
    initializeSensitivePatterns() {
        return [
            {
                name: 'Email Address',
                pattern: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g,
                severity: 'medium'
            },
            {
                name: 'Phone Number',
                pattern: /(\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}/g,
                severity: 'medium'
            },
            {
                name: 'Credit Card Number',
                pattern: /\b(?:\d{4}[-\s]?){3}\d{4}\b/g,
                severity: 'critical'
            },
            {
                name: 'Social Security Number',
                pattern: /\b\d{3}[-\s]?\d{2}[-\s]?\d{4}\b/g,
                severity: 'critical'
            },
            {
                name: 'IP Address',
                pattern: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g,
                severity: 'low'
            },
            {
                name: 'JWT Token',
                pattern: /eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*/g,
                severity: 'high'
            },
            {
                name: 'Bearer Token',
                pattern: /Bearer\s+[a-zA-Z0-9_-]{20,}/gi,
                severity: 'high'
            },
            {
                name: 'API Key Pattern',
                pattern: /api[_-]?key['":\s]*[a-zA-Z0-9_-]{20,}/gi,
                severity: 'high'
            },
            {
                name: 'Password Value',
                pattern: /password['":\s]*['"][^'"]{4,}['"]/gi,
                severity: 'high'
            },
            {
                name: 'Session ID',
                pattern: /session[_-]?id['":\s]*[a-zA-Z0-9_-]{16,}/gi,
                severity: 'high'
            },
            {
                name: 'Auth Token',
                pattern: /auth[_-]?token['":\s]*[a-zA-Z0-9_-]{16,}/gi,
                severity: 'high'
            },
            {
                name: 'Private Key Marker',
                pattern: /-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----/g,
                severity: 'critical'
            },
            {
                name: 'Database Connection',
                pattern: /(mongodb|mysql|postgres|redis):\/\/[^\s'"]+/gi,
                severity: 'critical'
            },
            {
                name: 'SQL Query',
                pattern: /\b(SELECT|INSERT|UPDATE|DELETE)\s+.*(FROM|INTO|SET)\s+/gi,
                severity: 'medium'
            },
            {
                name: 'File Path',
                pattern: /[cC]:\\(?:Users|Windows|Program Files)[^\s'"]+/g,
                severity: 'low'
            },
            {
                name: 'Unix Path',
                pattern: /\/(?:home|etc|var|usr)\/[^\s'"]+/g,
                severity: 'low'
            }
        ];
    }

    /**
     * Clear previous analysis data
     */
    reset() {
        this.logs = [];
        this.findings = [];
    }

    /**
     * Add a console log entry
     * @param {Object} entry - Log entry
     */
    addLog(entry) {
        const logEntry = {
            id: `log-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
            timestamp: new Date().toISOString(),
            level: entry.level || 'log',
            message: entry.message || '',
            source: entry.source || 'unknown',
            lineNumber: entry.lineNumber,
            columnNumber: entry.columnNumber,
            stackTrace: entry.stackTrace || null
        };

        this.logs.push(logEntry);

        // Analyze the log entry
        const entryFindings = this.analyzeLogEntry(logEntry);
        this.findings.push(...entryFindings);

        return logEntry;
    }

    /**
     * Analyze a single log entry
     * @param {Object} entry - Log entry
     * @returns {Array} Findings from this entry
     */
    analyzeLogEntry(entry) {
        const findings = [];
        const message = String(entry.message);

        // Check for sensitive data patterns
        this.sensitivePatterns.forEach(({ name, pattern, severity }) => {
            const matches = message.match(pattern);
            if (matches && matches.length > 0) {
                findings.push({
                    severity,
                    category: 'console',
                    title: `${name} exposed in console`,
                    description: `Sensitive data (${name}) found in console ${entry.level}`,
                    location: entry.source ? `${entry.source}:${entry.lineNumber}` : 'Console',
                    evidence: this.sanitizeEvidence(message, 150),
                    logId: entry.id
                });
            }
        });

        // Check for error patterns that reveal information
        if (entry.level === 'error') {
            const errorAnalysis = this.analyzeErrorMessage(entry);
            findings.push(...errorAnalysis);
        }

        // Check for security-related warnings
        if (entry.level === 'warn') {
            const warningAnalysis = this.analyzeWarningMessage(entry);
            findings.push(...warningAnalysis);
        }

        return findings;
    }

    /**
     * Analyze error messages for security issues
     * @param {Object} entry - Log entry
     * @returns {Array} Findings
     */
    analyzeErrorMessage(entry) {
        const findings = [];
        const message = String(entry.message).toLowerCase();

        // Check for stack traces with internal paths
        if (entry.stackTrace) {
            const internalPaths = entry.stackTrace.match(/\/[^\s:]+\.(js|ts|jsx|tsx):\d+:\d+/g);
            if (internalPaths && internalPaths.length > 0) {
                findings.push({
                    severity: 'low',
                    category: 'console',
                    title: 'Stack trace exposes internal paths',
                    description: 'Error stack traces may reveal application structure',
                    location: 'Console Error',
                    evidence: this.sanitizeEvidence(entry.stackTrace, 200),
                    logId: entry.id
                });
            }
        }

        // Check for authentication errors
        if (/auth(entication|orization)?\s*(failed|error|denied)/i.test(message)) {
            findings.push({
                severity: 'info',
                category: 'console',
                title: 'Authentication error logged',
                description: 'Authentication errors may reveal valid usernames or timing info',
                location: 'Console Error',
                evidence: this.sanitizeEvidence(entry.message, 100),
                logId: entry.id
            });
        }

        // Check for database errors
        if (/database|mysql|postgres|mongodb|sql/i.test(message)) {
            findings.push({
                severity: 'medium',
                category: 'console',
                title: 'Database error exposed',
                description: 'Database errors may reveal backend structure',
                location: 'Console Error',
                evidence: this.sanitizeEvidence(entry.message, 150),
                logId: entry.id
            });
        }

        // Check for API errors with details
        if (/api|endpoint|request\s+failed/i.test(message)) {
            if (/\b(404|401|403|500|502|503)\b/.test(message)) {
                findings.push({
                    severity: 'info',
                    category: 'console',
                    title: 'API error with status code',
                    description: 'API error details logged to console',
                    location: 'Console Error',
                    evidence: this.sanitizeEvidence(entry.message, 150),
                    logId: entry.id
                });
            }
        }

        return findings;
    }

    /**
     * Analyze warning messages for security issues
     * @param {Object} entry - Log entry
     * @returns {Array} Findings
     */
    analyzeWarningMessage(entry) {
        const findings = [];
        const message = String(entry.message);

        // Check for CSP violations
        if (/Content.?Security.?Policy|CSP/i.test(message)) {
            findings.push({
                severity: 'medium',
                category: 'console',
                title: 'Content Security Policy violation',
                description: 'CSP warning indicates inline scripts or blocked resources',
                location: 'Console Warning',
                evidence: this.sanitizeEvidence(message, 150),
                logId: entry.id
            });
        }

        // Check for CORS issues
        if (/CORS|Cross.?Origin|Access.?Control/i.test(message)) {
            findings.push({
                severity: 'info',
                category: 'console',
                title: 'CORS warning detected',
                description: 'Cross-origin resource sharing issues may affect functionality',
                location: 'Console Warning',
                evidence: this.sanitizeEvidence(message, 150),
                logId: entry.id
            });
        }

        // Check for mixed content warnings
        if (/mixed\s+content|http.*https|blocked.*insecure/i.test(message)) {
            findings.push({
                severity: 'medium',
                category: 'console',
                title: 'Mixed content warning',
                description: 'Loading insecure resources on secure page',
                location: 'Console Warning',
                evidence: this.sanitizeEvidence(message, 150),
                logId: entry.id
            });
        }

        // Check for deprecated API warnings
        if (/deprecated|will\s+be\s+removed|legacy/i.test(message)) {
            findings.push({
                severity: 'low',
                category: 'console',
                title: 'Deprecated API usage',
                description: 'Application uses deprecated APIs that may be removed',
                location: 'Console Warning',
                evidence: this.sanitizeEvidence(message, 150),
                logId: entry.id
            });
        }

        // Check for insecure cookie warnings
        if (/cookie.*samesite|secure.*cookie/i.test(message)) {
            findings.push({
                severity: 'medium',
                category: 'console',
                title: 'Insecure cookie warning',
                description: 'Cookie security attributes may be misconfigured',
                location: 'Console Warning',
                evidence: this.sanitizeEvidence(message, 150),
                logId: entry.id
            });
        }

        return findings;
    }

    /**
     * Analyze all logs in bulk
     * @param {Array} logs - Array of log entries
     * @returns {Object} Analysis results
     */
    analyzeBulk(logs) {
        const results = {
            totalLogs: logs.length,
            byLevel: { log: 0, warn: 0, error: 0, info: 0, debug: 0 },
            findings: [],
            patterns: {}
        };

        logs.forEach(log => {
            results.byLevel[log.level] = (results.byLevel[log.level] || 0) + 1;
            const logFindings = this.analyzeLogEntry(log);
            results.findings.push(...logFindings);
        });

        // Identify repeated patterns (may indicate issues)
        const messageFrequency = {};
        logs.forEach(log => {
            const key = log.message.substring(0, 100);
            messageFrequency[key] = (messageFrequency[key] || 0) + 1;
        });

        results.frequentMessages = Object.entries(messageFrequency)
            .filter(([_, count]) => count > 3)
            .map(([message, count]) => ({ message, count }))
            .sort((a, b) => b.count - a.count)
            .slice(0, 10);

        return results;
    }

    /**
     * Sanitize evidence for display
     * @param {string} text - Text to sanitize
     * @param {number} maxLength - Maximum length
     * @returns {string} Sanitized text
     */
    sanitizeEvidence(text, maxLength) {
        // Truncate
        let sanitized = text.length > maxLength ? text.substring(0, maxLength) + '...' : text;

        // Mask potential secrets
        sanitized = sanitized.replace(/password['":\s]*['"][^'"]+['"]/gi, 'password":"[REDACTED]"');
        sanitized = sanitized.replace(/token['":\s]*['"][^'"]+['"]/gi, 'token":"[REDACTED]"');

        return sanitized;
    }

    /**
     * Get summary statistics
     * @returns {Object} Statistics
     */
    getStatistics() {
        const stats = {
            totalLogs: this.logs.length,
            byLevel: { log: 0, warn: 0, error: 0, info: 0, debug: 0 },
            findingsCount: this.findings.length,
            bySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
        };

        this.logs.forEach(log => {
            stats.byLevel[log.level] = (stats.byLevel[log.level] || 0) + 1;
        });

        this.findings.forEach(finding => {
            stats.bySeverity[finding.severity] = (stats.bySeverity[finding.severity] || 0) + 1;
        });

        return stats;
    }

    /**
     * Get all logs
     * @returns {Array} All logs
     */
    getLogs() {
        return this.logs;
    }

    /**
     * Get all findings
     * @returns {Array} All findings
     */
    getFindings() {
        return this.findings;
    }
}

module.exports = ConsoleAnalyzer;
