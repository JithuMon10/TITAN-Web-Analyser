/**
 * TITAN-Web Analyser - Data Flow Analyzer Module
 * Analyzes data structures and identifies overexposed data
 */

/**
 * Data Flow Analyzer
 * Examines API responses and data structures for security issues
 */
class DataFlowAnalyzer {
    constructor() {
        this.dataStructures = [];
        this.findings = [];
        this.schemas = new Map();
        this.sensitiveFields = this.initializeSensitiveFields();
    }

    /**
     * Initialize known sensitive field names
     * @returns {Array} Sensitive field patterns
     */
    initializeSensitiveFields() {
        return [
            { pattern: /password/i, severity: 'critical', category: 'credentials' },
            { pattern: /secret/i, severity: 'critical', category: 'credentials' },
            { pattern: /api[_-]?key/i, severity: 'high', category: 'credentials' },
            { pattern: /private[_-]?key/i, severity: 'critical', category: 'credentials' },
            { pattern: /access[_-]?token/i, severity: 'high', category: 'token' },
            { pattern: /refresh[_-]?token/i, severity: 'high', category: 'token' },
            { pattern: /auth[_-]?token/i, severity: 'high', category: 'token' },
            { pattern: /session[_-]?id/i, severity: 'high', category: 'session' },
            { pattern: /credit[_-]?card/i, severity: 'critical', category: 'financial' },
            { pattern: /card[_-]?number/i, severity: 'critical', category: 'financial' },
            { pattern: /cvv/i, severity: 'critical', category: 'financial' },
            { pattern: /bank[_-]?account/i, severity: 'critical', category: 'financial' },
            { pattern: /ssn|social[_-]?security/i, severity: 'critical', category: 'pii' },
            { pattern: /date[_-]?of[_-]?birth|dob|birthday/i, severity: 'medium', category: 'pii' },
            { pattern: /email/i, severity: 'low', category: 'pii' },
            { pattern: /phone/i, severity: 'low', category: 'pii' },
            { pattern: /address/i, severity: 'low', category: 'pii' },
            { pattern: /salary|income|wage/i, severity: 'high', category: 'financial' },
            { pattern: /medical|health|diagnosis/i, severity: 'high', category: 'medical' },
            { pattern: /is[_-]?admin|is[_-]?superuser|role/i, severity: 'medium', category: 'authorization' },
            { pattern: /permission|privilege/i, severity: 'medium', category: 'authorization' },
            { pattern: /internal[_-]?id|debug/i, severity: 'low', category: 'internal' }
        ];
    }

    /**
     * Reset analyzer state
     */
    reset() {
        this.dataStructures = [];
        this.findings = [];
        this.schemas.clear();
    }

    /**
     * Analyze JSON response data
     * @param {Object|string} data - JSON data
     * @param {string} source - Data source (URL or context)
     * @returns {Object} Analysis result
     */
    analyzeJsonResponse(data, source) {
        let parsedData = data;
        if (typeof data === 'string') {
            try {
                parsedData = JSON.parse(data);
            } catch (e) {
                return { error: 'Invalid JSON' };
            }
        }

        const analysis = {
            source,
            timestamp: new Date().toISOString(),
            structure: this.inferStructure(parsedData),
            sensitiveFields: [],
            findings: []
        };

        // Analyze for sensitive fields
        const sensitiveFindings = this.findSensitiveFields(parsedData, source, '');
        analysis.sensitiveFields = sensitiveFindings.map(f => f.path);
        analysis.findings.push(...sensitiveFindings);

        // Check for overexposure patterns
        const overexposureFindings = this.detectOverexposure(parsedData, source);
        analysis.findings.push(...overexposureFindings);

        // Store structure
        this.dataStructures.push(analysis);
        this.findings.push(...analysis.findings);

        return analysis;
    }

    /**
     * Infer data structure/schema
     * @param {*} data - Data to analyze
     * @param {number} depth - Current depth
     * @returns {Object} Inferred structure
     */
    inferStructure(data, depth = 0) {
        if (depth > 10) return { type: 'max_depth_reached' };

        if (data === null) return { type: 'null' };
        if (data === undefined) return { type: 'undefined' };

        const type = typeof data;

        if (type === 'string') {
            return {
                type: 'string',
                length: data.length,
                format: this.detectFormat(data)
            };
        }

        if (type === 'number') {
            return {
                type: Number.isInteger(data) ? 'integer' : 'float',
                value: data
            };
        }

        if (type === 'boolean') {
            return { type: 'boolean' };
        }

        if (Array.isArray(data)) {
            const itemStructures = data.slice(0, 3).map(item => this.inferStructure(item, depth + 1));
            return {
                type: 'array',
                length: data.length,
                itemTypes: [...new Set(itemStructures.map(s => s.type))],
                sample: itemStructures[0] || null
            };
        }

        if (type === 'object') {
            const fields = {};
            Object.keys(data).forEach(key => {
                fields[key] = this.inferStructure(data[key], depth + 1);
            });
            return {
                type: 'object',
                fieldCount: Object.keys(data).length,
                fields
            };
        }

        return { type };
    }

    /**
     * Detect string format
     * @param {string} value - String value
     * @returns {string} Detected format
     */
    detectFormat(value) {
        if (/^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}:\d{2})?/.test(value)) return 'datetime';
        if (/^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(value)) return 'email';
        if (/^https?:\/\//.test(value)) return 'url';
        if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value)) return 'uuid';
        if (/^\+?[\d\s-()]{10,}$/.test(value)) return 'phone';
        if (/^eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*$/.test(value)) return 'jwt';
        if (value.length > 100) return 'long_text';
        return 'string';
    }

    /**
     * Find sensitive fields in data
     * @param {*} data - Data to analyze
     * @param {string} source - Data source
     * @param {string} path - Current path
     * @returns {Array} Sensitive field findings
     */
    findSensitiveFields(data, source, path) {
        const findings = [];

        if (data === null || data === undefined) return findings;

        if (typeof data === 'object' && !Array.isArray(data)) {
            Object.entries(data).forEach(([key, value]) => {
                const currentPath = path ? `${path}.${key}` : key;

                // Check if field name matches sensitive patterns
                for (const { pattern, severity, category } of this.sensitiveFields) {
                    if (pattern.test(key)) {
                        const hasValue = value !== null && value !== undefined && value !== '';
                        findings.push({
                            severity: hasValue ? severity : 'info',
                            category: 'dataflow',
                            title: `Sensitive field exposed: ${key}`,
                            description: `Field "${key}" (${category}) found in API response${hasValue ? ' with value' : ''}`,
                            location: source,
                            evidence: `${currentPath}: ${this.sanitizeValue(value)}`,
                            path: currentPath,
                            fieldCategory: category
                        });
                        break;
                    }
                }

                // Check value patterns
                if (typeof value === 'string') {
                    const valueFindings = this.checkValuePatterns(value, currentPath, source);
                    findings.push(...valueFindings);
                }

                // Recurse into nested objects
                const nestedFindings = this.findSensitiveFields(value, source, currentPath);
                findings.push(...nestedFindings);
            });
        } else if (Array.isArray(data)) {
            data.slice(0, 5).forEach((item, index) => {
                const currentPath = `${path}[${index}]`;
                const nestedFindings = this.findSensitiveFields(item, source, currentPath);
                findings.push(...nestedFindings);
            });
        }

        return findings;
    }

    /**
     * Check for sensitive value patterns
     * @param {string} value - Value to check
     * @param {string} path - Field path
     * @param {string} source - Data source
     * @returns {Array} Findings
     */
    checkValuePatterns(value, path, source) {
        const findings = [];

        const valuePatterns = [
            { pattern: /^eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*$/, name: 'JWT Token', severity: 'high' },
            { pattern: /^[A-Za-z0-9+/]{40,}={0,2}$/, name: 'Base64 encoded data (possible token)', severity: 'medium' },
            { pattern: /-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----/, name: 'Private Key', severity: 'critical' },
            { pattern: /^AKIA[0-9A-Z]{16}$/, name: 'AWS Access Key', severity: 'critical' },
            { pattern: /^\d{3}-\d{2}-\d{4}$/, name: 'SSN-like pattern', severity: 'high' },
            { pattern: /^(?:\d{4}[-\s]?){3}\d{4}$/, name: 'Credit card-like pattern', severity: 'critical' }
        ];

        valuePatterns.forEach(({ pattern, name, severity }) => {
            if (pattern.test(value)) {
                findings.push({
                    severity,
                    category: 'dataflow',
                    title: `${name} detected in data`,
                    description: `Value at "${path}" matches ${name} pattern`,
                    location: source,
                    evidence: `${path}: ${this.sanitizeValue(value)}`,
                    path
                });
            }
        });

        return findings;
    }

    /**
     * Detect data overexposure patterns
     * @param {*} data - Data to analyze
     * @param {string} source - Data source
     * @returns {Array} Findings
     */
    detectOverexposure(data, source) {
        const findings = [];

        if (typeof data !== 'object' || data === null) return findings;

        // Check for large field counts (might be overfetching)
        const fieldCount = this.countFields(data);
        if (fieldCount > 50) {
            findings.push({
                severity: 'info',
                category: 'dataflow',
                title: 'Large data structure in response',
                description: `Response contains ${fieldCount} fields - consider if all are needed`,
                location: source,
                evidence: `Field count: ${fieldCount}`
            });
        }

        // Check for internal/debug fields
        const internalFields = this.findInternalFields(data);
        if (internalFields.length > 0) {
            findings.push({
                severity: 'low',
                category: 'dataflow',
                title: 'Internal/debug fields exposed',
                description: 'Response contains fields that may be internal implementation details',
                location: source,
                evidence: `Fields: ${internalFields.slice(0, 5).join(', ')}`
            });
        }

        // Check for user data mixed with system data
        const hasUserData = this.containsUserData(data);
        const hasSystemData = this.containsSystemData(data);
        if (hasUserData && hasSystemData) {
            findings.push({
                severity: 'info',
                category: 'dataflow',
                title: 'Mixed user and system data',
                description: 'Response combines user data with system/internal data',
                location: source
            });
        }

        return findings;
    }

    /**
     * Count total fields in nested object
     * @param {*} data - Data to count
     * @returns {number} Field count
     */
    countFields(data) {
        if (typeof data !== 'object' || data === null) return 0;

        let count = 0;
        if (Array.isArray(data)) {
            data.forEach(item => count += this.countFields(item));
        } else {
            Object.keys(data).forEach(key => {
                count++;
                count += this.countFields(data[key]);
            });
        }
        return count;
    }

    /**
     * Find internal/debug field names
     * @param {Object} data - Data to analyze
     * @returns {Array} Internal field names
     */
    findInternalFields(data) {
        const internalPatterns = [
            /^_/, // Leading underscore
            /internal/i,
            /debug/i,
            /temp/i,
            /cache/i,
            /meta$/i,
            /__/  // Double underscore
        ];

        const internalFields = [];

        const search = (obj, prefix = '') => {
            if (typeof obj !== 'object' || obj === null) return;
            Object.keys(obj).forEach(key => {
                if (internalPatterns.some(p => p.test(key))) {
                    internalFields.push(prefix + key);
                }
                if (typeof obj[key] === 'object') {
                    search(obj[key], prefix + key + '.');
                }
            });
        };

        search(data);
        return internalFields;
    }

    /**
     * Check if data contains user-identifiable fields
     * @param {*} data - Data to check
     * @returns {boolean}
     */
    containsUserData(data) {
        const userFields = ['email', 'username', 'name', 'phone', 'address', 'user'];
        const jsonStr = JSON.stringify(data).toLowerCase();
        return userFields.some(field => jsonStr.includes(field));
    }

    /**
     * Check if data contains system/internal fields
     * @param {*} data - Data to check
     * @returns {boolean}
     */
    containsSystemData(data) {
        const systemFields = ['created_at', 'updated_at', 'id', '_id', 'version', 'metadata'];
        const jsonStr = JSON.stringify(data).toLowerCase();
        return systemFields.some(field => jsonStr.includes(field));
    }

    /**
     * Sanitize value for display
     * @param {*} value - Value to sanitize
     * @returns {string} Sanitized value
     */
    sanitizeValue(value) {
        if (value === null) return 'null';
        if (value === undefined) return 'undefined';

        const str = String(value);
        if (str.length <= 10) return str;
        return str.substring(0, 8) + '***';
    }

    /**
     * Get schema comparison for an endpoint
     * @param {string} endpoint - Endpoint path
     * @returns {Object} Schema information
     */
    getSchemaForEndpoint(endpoint) {
        const relevantStructures = this.dataStructures.filter(s => s.source.includes(endpoint));
        return {
            endpoint,
            responseCount: relevantStructures.length,
            structures: relevantStructures.map(s => s.structure)
        };
    }

    /**
     * Get analysis statistics
     * @returns {Object} Statistics
     */
    getStatistics() {
        return {
            structuresAnalyzed: this.dataStructures.length,
            findingsCount: this.findings.length,
            bySeverity: this.countBySeverity(),
            byCategory: this.countByFieldCategory()
        };
    }

    /**
     * Count findings by severity
     * @returns {Object} Counts
     */
    countBySeverity() {
        const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
        this.findings.forEach(f => {
            counts[f.severity] = (counts[f.severity] || 0) + 1;
        });
        return counts;
    }

    /**
     * Count findings by field category
     * @returns {Object} Counts
     */
    countByFieldCategory() {
        const counts = {};
        this.findings.forEach(f => {
            if (f.fieldCategory) {
                counts[f.fieldCategory] = (counts[f.fieldCategory] || 0) + 1;
            }
        });
        return counts;
    }

    /**
     * Get all findings
     * @returns {Array} All findings
     */
    getFindings() {
        return this.findings;
    }
}

module.exports = DataFlowAnalyzer;
