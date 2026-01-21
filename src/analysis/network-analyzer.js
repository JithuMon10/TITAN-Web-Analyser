/**
 * TITAN-Web Analyser - Network Analyzer Module
 * Inspects HTTP/HTTPS traffic for security issues
 */

/**
 * Network Analyzer
 * Monitors and analyzes network requests/responses for security concerns
 */
class NetworkAnalyzer {
    constructor() {
        this.requests = [];
        this.findings = [];
        this.endpoints = new Map();
        this.thirdPartyDomains = new Set();
        this.baseUrl = '';
    }

    /**
     * Initialize with target URL
     * @param {string} url - Target URL
     */
    initialize(url) {
        this.baseUrl = new URL(url).origin;
        this.reset();
    }

    /**
     * Reset analyzer state
     */
    reset() {
        this.requests = [];
        this.findings = [];
        this.endpoints.clear();
        this.thirdPartyDomains.clear();
    }

    /**
     * Record a network request
     * @param {Object} request - Request details
     * @returns {Object} Processed request with findings
     */
    recordRequest(request) {
        const entry = {
            id: `req-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
            timestamp: new Date().toISOString(),
            url: request.url,
            method: request.method || 'GET',
            headers: request.headers || {},
            body: request.body || null,
            type: request.type || 'other',
            initiator: request.initiator || 'unknown'
        };

        this.requests.push(entry);

        // Analyze the request
        const requestFindings = this.analyzeRequest(entry);
        this.findings.push(...requestFindings);

        // Track endpoints
        this.trackEndpoint(entry);

        // Track third-party domains
        this.trackThirdParty(entry.url);

        return { entry, findings: requestFindings };
    }

    /**
     * Record a network response
     * @param {string} requestId - Associated request ID
     * @param {Object} response - Response details
     */
    recordResponse(requestId, response) {
        const request = this.requests.find(r => r.id === requestId);
        if (request) {
            request.response = {
                status: response.status,
                statusText: response.statusText,
                headers: response.headers || {},
                body: response.body || null,
                size: response.size || 0,
                timing: response.timing || null
            };

            // Analyze response
            const responseFindings = this.analyzeResponse(request);
            this.findings.push(...responseFindings);
        }
    }

    /**
     * Analyze a request for security issues
     * @param {Object} request - Request entry
     * @returns {Array} Findings
     */
    analyzeRequest(request) {
        const findings = [];
        const url = new URL(request.url);

        // Check for HTTP (non-HTTPS)
        if (url.protocol === 'http:' && !url.hostname.includes('localhost')) {
            findings.push({
                severity: 'high',
                category: 'network',
                title: 'Insecure HTTP request',
                description: 'Request sent over unencrypted HTTP connection',
                location: request.url,
                evidence: `${request.method} ${request.url}`
            });
        }

        // Check for sensitive data in URL parameters
        const sensitiveParams = this.checkSensitiveUrlParams(url);
        findings.push(...sensitiveParams);

        // Check for sensitive headers
        const sensitiveHeaders = this.checkSensitiveHeaders(request.headers, 'request');
        findings.push(...sensitiveHeaders);

        // Check for credentials in URL
        if (url.username || url.password) {
            findings.push({
                severity: 'critical',
                category: 'network',
                title: 'Credentials in URL',
                description: 'Username/password embedded in request URL',
                location: request.url,
                evidence: `Credentials in URL: ${url.username}:***`
            });
        }

        return findings;
    }

    /**
     * Analyze a response for security issues
     * @param {Object} request - Request with response
     * @returns {Array} Findings
     */
    analyzeResponse(request) {
        const findings = [];
        const response = request.response;
        if (!response) return findings;

        // Check security headers
        const headerFindings = this.checkSecurityHeaders(response.headers || {}, request.url);
        findings.push(...headerFindings);

        // Check for sensitive data in response headers
        const sensitiveHeaders = this.checkSensitiveHeaders(response.headers || {}, 'response');
        findings.push(...sensitiveHeaders);

        // Check for information disclosure in error responses
        if (response.status >= 400) {
            const errorFindings = this.analyzeErrorResponse(request, response);
            findings.push(...errorFindings);
        }

        // Check cookie security
        const cookieHeader = response.headers?.['set-cookie'] || response.headers?.['Set-Cookie'];
        if (cookieHeader) {
            const cookieFindings = this.analyzeCookieSecurity(cookieHeader, request.url);
            findings.push(...cookieFindings);
        }

        return findings;
    }

    /**
     * Check URL parameters for sensitive data
     * @param {URL} url - URL object
     * @returns {Array} Findings
     */
    checkSensitiveUrlParams(url) {
        const findings = [];
        const sensitiveParamNames = [
            'password', 'pwd', 'pass', 'passwd',
            'token', 'auth', 'api_key', 'apikey', 'api-key',
            'secret', 'key', 'access_token', 'refresh_token',
            'session', 'sessionid', 'session_id',
            'credit_card', 'cc', 'cvv', 'ssn',
            'private_key', 'secret_key'
        ];

        url.searchParams.forEach((value, key) => {
            const keyLower = key.toLowerCase();
            if (sensitiveParamNames.some(p => keyLower.includes(p))) {
                findings.push({
                    severity: 'high',
                    category: 'network',
                    title: `Sensitive parameter in URL: ${key}`,
                    description: 'Sensitive data passed in URL query string',
                    location: url.toString(),
                    evidence: `${key}=${value.substring(0, 5)}***`
                });
            }
        });

        return findings;
    }

    /**
     * Check for sensitive data in headers
     * @param {Object} headers - Headers object
     * @param {string} type - 'request' or 'response'
     * @returns {Array} Findings
     */
    checkSensitiveHeaders(headers, type) {
        const findings = [];

        // Check Authorization header for basic auth
        const authHeader = headers['authorization'] || headers['Authorization'];
        if (authHeader && authHeader.toLowerCase().startsWith('basic ')) {
            findings.push({
                severity: 'medium',
                category: 'network',
                title: 'Basic Authentication detected',
                description: 'Basic auth sends credentials in easily decoded format',
                location: `${type} headers`,
                evidence: 'Authorization: Basic ***'
            });
        }

        // Check for exposed server information
        if (type === 'response') {
            const serverInfo = ['server', 'x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version'];
            serverInfo.forEach(header => {
                const value = headers[header] || headers[header.toLowerCase()];
                if (value) {
                    findings.push({
                        severity: 'low',
                        category: 'network',
                        title: `Server information disclosure: ${header}`,
                        description: 'Server version information may help attackers',
                        location: 'Response headers',
                        evidence: `${header}: ${value}`
                    });
                }
            });
        }

        return findings;
    }

    /**
     * Check security headers
     * @param {Object} headers - Response headers
     * @param {string} url - Request URL
     * @returns {Array} Findings
     */
    checkSecurityHeaders(headers, url) {
        const findings = [];
        const normalizedHeaders = this.normalizeHeaders(headers);

        const securityHeaders = [
            {
                name: 'Content-Security-Policy',
                importance: 'high',
                description: 'Prevents XSS and data injection attacks'
            },
            {
                name: 'X-Content-Type-Options',
                importance: 'medium',
                expectedValue: 'nosniff',
                description: 'Prevents MIME type sniffing'
            },
            {
                name: 'X-Frame-Options',
                importance: 'medium',
                description: 'Prevents clickjacking attacks'
            },
            {
                name: 'Strict-Transport-Security',
                importance: 'high',
                description: 'Enforces HTTPS connections'
            },
            {
                name: 'X-XSS-Protection',
                importance: 'low',
                description: 'Legacy XSS filter (deprecated but still useful)'
            },
            {
                name: 'Referrer-Policy',
                importance: 'low',
                description: 'Controls referrer information leakage'
            },
            {
                name: 'Permissions-Policy',
                importance: 'low',
                description: 'Controls browser feature access'
            }
        ];

        securityHeaders.forEach(header => {
            const value = normalizedHeaders[header.name.toLowerCase()];
            if (!value) {
                findings.push({
                    severity: header.importance === 'high' ? 'high' : 'medium',
                    category: 'network',
                    title: `Missing security header: ${header.name}`,
                    description: header.description,
                    location: url,
                    evidence: `Header not present: ${header.name}`
                });
            } else if (header.expectedValue && value !== header.expectedValue) {
                findings.push({
                    severity: 'low',
                    category: 'network',
                    title: `Suboptimal ${header.name} value`,
                    description: `Expected "${header.expectedValue}", got "${value}"`,
                    location: url,
                    evidence: `${header.name}: ${value}`
                });
            }
        });

        // Check CSP for unsafe values
        const csp = normalizedHeaders['content-security-policy'];
        if (csp) {
            if (csp.includes("'unsafe-inline'")) {
                findings.push({
                    severity: 'medium',
                    category: 'network',
                    title: 'CSP allows unsafe-inline',
                    description: 'Content Security Policy permits inline scripts/styles',
                    location: url,
                    evidence: 'CSP contains unsafe-inline'
                });
            }
            if (csp.includes("'unsafe-eval'")) {
                findings.push({
                    severity: 'medium',
                    category: 'network',
                    title: 'CSP allows unsafe-eval',
                    description: 'Content Security Policy permits eval()',
                    location: url,
                    evidence: 'CSP contains unsafe-eval'
                });
            }
        }

        return findings;
    }

    /**
     * Analyze cookie security
     * @param {string|Array} cookieHeader - Set-Cookie header
     * @param {string} url - Request URL
     * @returns {Array} Findings
     */
    analyzeCookieSecurity(cookieHeader, url) {
        const findings = [];
        const cookies = Array.isArray(cookieHeader) ? cookieHeader : [cookieHeader];

        cookies.forEach(cookie => {
            const cookieLower = cookie.toLowerCase();
            const cookieName = cookie.split('=')[0].trim();

            // Check for missing Secure flag
            if (!cookieLower.includes('secure')) {
                findings.push({
                    severity: 'medium',
                    category: 'network',
                    title: `Cookie missing Secure flag: ${cookieName}`,
                    description: 'Cookie can be transmitted over HTTP',
                    location: url,
                    evidence: `Set-Cookie: ${cookieName}=...`
                });
            }

            // Check for missing HttpOnly flag
            if (!cookieLower.includes('httponly')) {
                findings.push({
                    severity: 'medium',
                    category: 'network',
                    title: `Cookie missing HttpOnly flag: ${cookieName}`,
                    description: 'Cookie accessible to JavaScript (XSS risk)',
                    location: url,
                    evidence: `Set-Cookie: ${cookieName}=...`
                });
            }

            // Check for missing SameSite attribute
            if (!cookieLower.includes('samesite')) {
                findings.push({
                    severity: 'low',
                    category: 'network',
                    title: `Cookie missing SameSite attribute: ${cookieName}`,
                    description: 'Cookie may be sent in cross-site requests (CSRF risk)',
                    location: url,
                    evidence: `Set-Cookie: ${cookieName}=...`
                });
            }

            // Check for SameSite=None without Secure
            if (cookieLower.includes('samesite=none') && !cookieLower.includes('secure')) {
                findings.push({
                    severity: 'high',
                    category: 'network',
                    title: `SameSite=None without Secure: ${cookieName}`,
                    description: 'SameSite=None requires Secure flag',
                    location: url,
                    evidence: `Set-Cookie: ${cookieName}=...`
                });
            }
        });

        return findings;
    }

    /**
     * Analyze error responses for information disclosure
     * @param {Object} request - Request entry
     * @param {Object} response - Response data
     * @returns {Array} Findings
     */
    analyzeErrorResponse(request, response) {
        const findings = [];

        // Check for detailed error messages
        if (response.body) {
            const body = typeof response.body === 'string' ? response.body : JSON.stringify(response.body);

            // Check for stack traces
            if (/at\s+\S+\s+\(.*:\d+:\d+\)/i.test(body)) {
                findings.push({
                    severity: 'medium',
                    category: 'network',
                    title: 'Stack trace in error response',
                    description: 'Detailed error information may reveal internal structure',
                    location: request.url,
                    evidence: `HTTP ${response.status} response contains stack trace`
                });
            }

            // Check for SQL errors
            if (/SQL|mysql|postgres|oracle|sqlite/i.test(body)) {
                findings.push({
                    severity: 'high',
                    category: 'network',
                    title: 'Database error in response',
                    description: 'Database errors may reveal schema information',
                    location: request.url,
                    evidence: `HTTP ${response.status} response contains database error`
                });
            }
        }

        return findings;
    }

    /**
     * Track endpoint usage
     * @param {Object} request - Request entry
     */
    trackEndpoint(request) {
        const url = new URL(request.url);
        const endpoint = `${request.method} ${url.pathname}`;

        if (!this.endpoints.has(endpoint)) {
            this.endpoints.set(endpoint, {
                method: request.method,
                pathname: url.pathname,
                calls: 0,
                parameters: new Set()
            });
        }

        const endpointData = this.endpoints.get(endpoint);
        endpointData.calls++;
        url.searchParams.forEach((_, key) => endpointData.parameters.add(key));
    }

    /**
     * Track third-party domains
     * @param {string} url - Request URL
     */
    trackThirdParty(url) {
        try {
            const domain = new URL(url).hostname;
            if (!domain.includes(new URL(this.baseUrl).hostname)) {
                this.thirdPartyDomains.add(domain);
            }
        } catch { }
    }

    /**
     * Normalize header names to lowercase
     * @param {Object} headers - Headers object
     * @returns {Object} Normalized headers
     */
    normalizeHeaders(headers) {
        const normalized = {};
        Object.entries(headers).forEach(([key, value]) => {
            normalized[key.toLowerCase()] = value;
        });
        return normalized;
    }

    /**
     * Get analysis statistics
     * @returns {Object} Statistics
     */
    getStatistics() {
        return {
            totalRequests: this.requests.length,
            byMethod: this.countByMethod(),
            byStatus: this.countByStatus(),
            endpoints: this.endpoints.size,
            thirdPartyDomains: this.thirdPartyDomains.size,
            findingsCount: this.findings.length
        };
    }

    /**
     * Count requests by method
     * @returns {Object} Counts by method
     */
    countByMethod() {
        const counts = {};
        this.requests.forEach(r => {
            counts[r.method] = (counts[r.method] || 0) + 1;
        });
        return counts;
    }

    /**
     * Count requests by response status
     * @returns {Object} Counts by status
     */
    countByStatus() {
        const counts = {};
        this.requests.forEach(r => {
            if (r.response) {
                const category = Math.floor(r.response.status / 100) + 'xx';
                counts[category] = (counts[category] || 0) + 1;
            }
        });
        return counts;
    }

    /**
     * Get third-party domains
     * @returns {Array} Third-party domains
     */
    getThirdPartyDomains() {
        return Array.from(this.thirdPartyDomains);
    }

    /**
     * Get all requests
     * @returns {Array} All requests
     */
    getRequests() {
        return this.requests;
    }

    /**
     * Get all findings
     * @returns {Array} All findings
     */
    getFindings() {
        return this.findings;
    }
}

module.exports = NetworkAnalyzer;
