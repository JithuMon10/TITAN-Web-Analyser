/**
 * TITAN-Web Analyser - Source Code Inspector Module
 * Analyzes HTML, CSS, and JavaScript for security issues
 */

const esprima = require('esprima');

/**
 * Source Code Inspector
 * Detects hardcoded secrets, debug artifacts, and security issues in client-side code
 */
class SourceInspector {
    constructor() {
        this.findings = [];
        this.scripts = new Map();
        this.dependencies = [];
    }

    /**
     * Clear previous analysis data
     */
    reset() {
        this.findings = [];
        this.scripts.clear();
        this.dependencies = [];
    }

    /**
     * Analyze HTML content for security issues
     * @param {string} html - HTML content
     * @param {string} url - Source URL
     * @returns {Array} Findings
     */
    analyzeHtml(html, url) {
        const findings = [];

        // Check for inline JavaScript with sensitive data
        const inlineScripts = this.extractInlineScripts(html);
        inlineScripts.forEach((script, index) => {
            const scriptFindings = this.analyzeJavaScript(script, `${url} (inline script #${index + 1})`);
            findings.push(...scriptFindings);
        });

        // Check for sensitive form fields
        const formIssues = this.analyzeFormSecurity(html, url);
        findings.push(...formIssues);

        // Check for dangerous HTML patterns
        const htmlIssues = this.analyzeHtmlPatterns(html, url);
        findings.push(...htmlIssues);

        // Check for sensitive comments
        const commentIssues = this.analyzeHtmlComments(html, url);
        findings.push(...commentIssues);

        return findings;
    }

    /**
     * Extract inline scripts from HTML
     * @param {string} html - HTML content
     * @returns {Array} Script contents
     */
    extractInlineScripts(html) {
        const scripts = [];
        const scriptPattern = /<script[^>]*>([^]*?)<\/script>/gi;
        let match;

        while ((match = scriptPattern.exec(html)) !== null) {
            // Skip external scripts
            if (!/src\s*=/.test(match[0])) {
                scripts.push(match[1]);
            }
        }

        return scripts;
    }

    /**
     * Analyze form security
     * @param {string} html - HTML content
     * @param {string} url - Source URL
     * @returns {Array} Findings
     */
    analyzeFormSecurity(html, url) {
        const findings = [];

        // Check for password fields without autocomplete="off"
        const passwordPattern = /<input[^>]*type\s*=\s*['"]password['"][^>]*>/gi;
        let match;
        while ((match = passwordPattern.exec(html)) !== null) {
            if (!/autocomplete\s*=\s*['"]off['"]/.test(match[0]) &&
                !/autocomplete\s*=\s*['"]new-password['"]/.test(match[0])) {
                findings.push({
                    severity: 'low',
                    category: 'source',
                    title: 'Password field without autocomplete disabled',
                    description: 'Password field may allow browser to store credentials',
                    location: url,
                    evidence: this.truncate(match[0], 100)
                });
            }
        }

        // Check for forms without CSRF protection
        const formPattern = /<form[^>]*>([^]*?)<\/form>/gi;
        while ((match = formPattern.exec(html)) !== null) {
            const formContent = match[1];
            const hasCSRF = /csrf|token|authenticity/i.test(formContent);
            const isPost = /method\s*=\s*['"]post['"]/.test(match[0]);

            if (isPost && !hasCSRF) {
                findings.push({
                    severity: 'medium',
                    category: 'source',
                    title: 'POST form without apparent CSRF protection',
                    description: 'Form submits data without visible CSRF token',
                    location: url,
                    evidence: this.truncate(match[0], 150)
                });
            }
        }

        // Check for forms submitting to HTTP
        const httpFormPattern = /<form[^>]*action\s*=\s*['"]http:\/\/[^'"]+['"][^>]*>/gi;
        while ((match = httpFormPattern.exec(html)) !== null) {
            findings.push({
                severity: 'high',
                category: 'source',
                title: 'Form submits data over HTTP',
                description: 'Form action uses unencrypted HTTP connection',
                location: url,
                evidence: this.truncate(match[0], 100)
            });
        }

        return findings;
    }

    /**
     * Analyze HTML patterns for security issues
     * @param {string} html - HTML content
     * @param {string} url - Source URL
     * @returns {Array} Findings
     */
    analyzeHtmlPatterns(html, url) {
        const findings = [];

        // Check for dangerous target="_blank" without rel="noopener"
        const targetBlankPattern = /<a[^>]*target\s*=\s*['"]_blank['"][^>]*>/gi;
        let match;
        while ((match = targetBlankPattern.exec(html)) !== null) {
            if (!/rel\s*=\s*['"][^'"]*noopener/.test(match[0])) {
                findings.push({
                    severity: 'low',
                    category: 'source',
                    title: 'Link with target="_blank" missing rel="noopener"',
                    description: 'Potential tabnabbing vulnerability',
                    location: url,
                    evidence: this.truncate(match[0], 100)
                });
            }
        }

        // Check for inline event handlers (potential XSS)
        const eventHandlers = ['onclick', 'onload', 'onerror', 'onmouseover', 'onfocus', 'onblur'];
        eventHandlers.forEach(handler => {
            const pattern = new RegExp(`<[^>]*${handler}\\s*=\\s*['"][^'"]*['"][^>]*>`, 'gi');
            while ((match = pattern.exec(html)) !== null) {
                findings.push({
                    severity: 'info',
                    category: 'source',
                    title: `Inline ${handler} event handler detected`,
                    description: 'Inline event handlers can be security-relevant in XSS context',
                    location: url,
                    evidence: this.truncate(match[0], 100)
                });
            }
        });

        // Check for base tag hijacking potential
        if (!/<base\s+href/i.test(html) && /<script|<link|<img/i.test(html)) {
            // This is informational - relative URLs without base tag could be targeted
        }

        return findings;
    }

    /**
     * Analyze HTML comments for sensitive data
     * @param {string} html - HTML content  
     * @param {string} url - Source URL
     * @returns {Array} Findings
     */
    analyzeHtmlComments(html, url) {
        const findings = [];
        const commentPattern = /<!--([^]*?)-->/g;
        let match;

        const sensitivePatterns = [
            { pattern: /password/i, title: 'Password reference in HTML comment' },
            { pattern: /api[_-]?key/i, title: 'API key reference in HTML comment' },
            { pattern: /secret/i, title: 'Secret reference in HTML comment' },
            { pattern: /TODO|FIXME|HACK|XXX/i, title: 'Development note in HTML comment' },
            { pattern: /debug|test/i, title: 'Debug/test reference in HTML comment' },
            { pattern: /admin|root/i, title: 'Admin reference in HTML comment' },
            { pattern: /SELECT|INSERT|UPDATE|DELETE/i, title: 'SQL keywords in HTML comment' }
        ];

        while ((match = commentPattern.exec(html)) !== null) {
            const comment = match[1];
            sensitivePatterns.forEach(({ pattern, title }) => {
                if (pattern.test(comment)) {
                    findings.push({
                        severity: pattern.source.includes('password|secret|api') ? 'medium' : 'low',
                        category: 'source',
                        title,
                        description: 'Sensitive information may be exposed in HTML comments',
                        location: url,
                        evidence: this.truncate(comment, 100)
                    });
                }
            });
        }

        return findings;
    }

    /**
     * Analyze JavaScript code for security issues
     * @param {string} jsContent - JavaScript content
     * @param {string} url - Source URL
     * @returns {Array} Findings
     */
    analyzeJavaScript(jsContent, url) {
        const findings = [];

        // Check for hardcoded secrets
        const secretFindings = this.detectHardcodedSecrets(jsContent, url);
        findings.push(...secretFindings);

        // Check for dangerous functions
        const dangerousFunctions = this.detectDangerousFunctions(jsContent, url);
        findings.push(...dangerousFunctions);

        // Check for debug statements
        const debugStatements = this.detectDebugStatements(jsContent, url);
        findings.push(...debugStatements);

        // Check for insecure patterns
        const insecurePatterns = this.detectInsecurePatterns(jsContent, url);
        findings.push(...insecurePatterns);

        // Try AST analysis for more sophisticated detection
        try {
            const astFindings = this.analyzeAST(jsContent, url);
            findings.push(...astFindings);
        } catch (e) {
            // AST parsing failed - likely minified or invalid JS
        }

        return findings;
    }

    /**
     * Detect hardcoded secrets in code
     * @param {string} content - Code content
     * @param {string} url - Source URL
     * @returns {Array} Findings
     */
    detectHardcodedSecrets(content, url) {
        const findings = [];

        const secretPatterns = [
            {
                name: 'AWS Access Key',
                pattern: /AKIA[0-9A-Z]{16}/g,
                severity: 'critical'
            },
            {
                name: 'AWS Secret Key',
                pattern: /[A-Za-z0-9/+=]{40}/g,
                severity: 'critical',
                contextRequired: /aws|amazon|s3/i
            },
            {
                name: 'Google API Key',
                pattern: /AIza[0-9A-Za-z_-]{35}/g,
                severity: 'high'
            },
            {
                name: 'GitHub Token',
                pattern: /ghp_[0-9a-zA-Z]{36}/g,
                severity: 'critical'
            },
            {
                name: 'Slack Token',
                pattern: /xox[baprs]-[0-9a-zA-Z]{10,48}/g,
                severity: 'high'
            },
            {
                name: 'Private Key',
                pattern: /-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----/g,
                severity: 'critical'
            },
            {
                name: 'Generic API Key',
                pattern: /['"]?api[_-]?key['"]?\s*[:=]\s*['"][a-zA-Z0-9_-]{20,}['"]/gi,
                severity: 'high'
            },
            {
                name: 'Generic Secret',
                pattern: /['"]?secret['"]?\s*[:=]\s*['"][a-zA-Z0-9_-]{16,}['"]/gi,
                severity: 'high'
            },
            {
                name: 'Password in Code',
                pattern: /['"]?password['"]?\s*[:=]\s*['"][^'"]{4,}['"]/gi,
                severity: 'high'
            },
            {
                name: 'Database Connection String',
                pattern: /(mongodb|mysql|postgres|redis):\/\/[^\s'"]+/gi,
                severity: 'critical'
            },
            {
                name: 'Bearer Token',
                pattern: /Bearer\s+[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+/g,
                severity: 'high'
            },
            {
                name: 'JWT Token',
                pattern: /eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*/g,
                severity: 'high'
            },
            {
                name: 'Stripe Key',
                pattern: /sk_(live|test)_[0-9a-zA-Z]{24}/g,
                severity: 'critical'
            },
            {
                name: 'Firebase Key',
                pattern: /AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}/g,
                severity: 'high'
            }
        ];

        secretPatterns.forEach(({ name, pattern, severity, contextRequired }) => {
            let match;
            while ((match = pattern.exec(content)) !== null) {
                // Skip if context is required but not present
                if (contextRequired && !contextRequired.test(content)) continue;

                findings.push({
                    severity,
                    category: 'source',
                    title: `Potential ${name} detected`,
                    description: 'Hardcoded credentials or secrets found in client-side code',
                    location: url,
                    evidence: this.sanitizeSecret(match[0])
                });
            }
        });

        return findings;
    }

    /**
     * Detect dangerous function usage
     * @param {string} content - Code content
     * @param {string} url - Source URL
     * @returns {Array} Findings
     */
    detectDangerousFunctions(content, url) {
        const findings = [];

        const dangerousFunctions = [
            { name: 'eval()', pattern: /\beval\s*\(/g, severity: 'high' },
            { name: 'Function()', pattern: /\bnew\s+Function\s*\(/g, severity: 'high' },
            { name: 'innerHTML', pattern: /\.innerHTML\s*=/g, severity: 'medium' },
            { name: 'outerHTML', pattern: /\.outerHTML\s*=/g, severity: 'medium' },
            { name: 'document.write()', pattern: /document\.write\s*\(/g, severity: 'medium' },
            { name: 'document.writeln()', pattern: /document\.writeln\s*\(/g, severity: 'medium' },
            { name: 'insertAdjacentHTML()', pattern: /\.insertAdjacentHTML\s*\(/g, severity: 'medium' },
            { name: 'setTimeout with string', pattern: /setTimeout\s*\(\s*['"`]/g, severity: 'high' },
            { name: 'setInterval with string', pattern: /setInterval\s*\(\s*['"`]/g, severity: 'high' },
            { name: 'location assignment', pattern: /location\s*=\s*[^=]/g, severity: 'info' },
            { name: 'window.open()', pattern: /window\.open\s*\(/g, severity: 'info' }
        ];

        dangerousFunctions.forEach(({ name, pattern, severity }) => {
            let match;
            while ((match = pattern.exec(content)) !== null) {
                const context = this.getContext(content, match.index, 50);
                findings.push({
                    severity,
                    category: 'source',
                    title: `Potentially dangerous ${name} usage`,
                    description: 'This function can be exploited for XSS if inputs are not sanitized',
                    location: url,
                    evidence: context
                });
            }
        });

        return findings;
    }

    /**
     * Detect debug statements
     * @param {string} content - Code content
     * @param {string} url - Source URL
     * @returns {Array} Findings
     */
    detectDebugStatements(content, url) {
        const findings = [];

        const debugPatterns = [
            { name: 'console.log', pattern: /console\.log\s*\(/g },
            { name: 'console.debug', pattern: /console\.debug\s*\(/g },
            { name: 'console.info', pattern: /console\.info\s*\(/g },
            { name: 'console.warn', pattern: /console\.warn\s*\(/g },
            { name: 'console.error', pattern: /console\.error\s*\(/g },
            { name: 'console.trace', pattern: /console\.trace\s*\(/g },
            { name: 'debugger statement', pattern: /\bdebugger\b/g },
            { name: 'alert()', pattern: /\balert\s*\(/g }
        ];

        debugPatterns.forEach(({ name, pattern }) => {
            const matches = content.match(pattern) || [];
            if (matches.length > 0) {
                findings.push({
                    severity: 'low',
                    category: 'source',
                    title: `Debug statement found: ${name}`,
                    description: `${matches.length} occurrence(s) of ${name} in production code`,
                    location: url,
                    evidence: `Found ${matches.length} instance(s)`
                });
            }
        });

        return findings;
    }

    /**
     * Detect insecure coding patterns
     * @param {string} content - Code content
     * @param {string} url - Source URL
     * @returns {Array} Findings
     */
    detectInsecurePatterns(content, url) {
        const findings = [];

        // Check for disabled security features
        if (/dangerouslySetInnerHTML/i.test(content)) {
            findings.push({
                severity: 'medium',
                category: 'source',
                title: 'React dangerouslySetInnerHTML usage',
                description: 'Potentially unsafe HTML injection in React component',
                location: url
            });
        }

        // Check for bypassSecurityTrustHtml in Angular
        if (/bypassSecurityTrust/i.test(content)) {
            findings.push({
                severity: 'medium',
                category: 'source',
                title: 'Angular security bypass detected',
                description: 'Angular DomSanitizer bypass may expose XSS vulnerabilities',
                location: url
            });
        }

        // Check for postMessage without origin check
        if (/addEventListener\s*\(\s*['"]message['"]/.test(content) &&
            !/origin\s*[=!]==/.test(content)) {
            findings.push({
                severity: 'medium',
                category: 'source',
                title: 'postMessage listener without origin check',
                description: 'Message event handler may be vulnerable to cross-origin attacks',
                location: url
            });
        }

        // Check for localStorage with sensitive data keywords
        if (/localStorage\.(setItem|getItem)\s*\([^)]*(?:password|token|secret|auth)/i.test(content)) {
            findings.push({
                severity: 'medium',
                category: 'source',
                title: 'Sensitive data in localStorage',
                description: 'Credentials or tokens stored in localStorage are vulnerable to XSS',
                location: url
            });
        }

        return findings;
    }

    /**
     * Analyze JavaScript AST for deeper inspection
     * @param {string} content - JavaScript content
     * @param {string} url - Source URL
     * @returns {Array} Findings
     */
    analyzeAST(content, url) {
        const findings = [];

        try {
            const ast = esprima.parseScript(content, { tolerant: true, comment: true });

            // Check comments in AST
            if (ast.comments) {
                ast.comments.forEach(comment => {
                    if (/TODO|FIXME|HACK|XXX|password|secret|api.?key/i.test(comment.value)) {
                        findings.push({
                            severity: 'low',
                            category: 'source',
                            title: 'Development comment in production code',
                            description: 'Code comments may reveal sensitive information',
                            location: url,
                            evidence: this.truncate(comment.value, 100)
                        });
                    }
                });
            }
        } catch (e) {
            // AST parsing failed - common with minified code
        }

        return findings;
    }

    /**
     * Analyze external JavaScript for known vulnerable versions
     * @param {string} jsContent - JavaScript content
     * @param {string} url - Script URL
     * @returns {Object} Library detection result
     */
    detectLibraries(jsContent, url) {
        const libraries = [];

        const librarySignatures = [
            { name: 'jQuery', pattern: /jquery[\/\s]+v?(\d+\.\d+\.\d+)/i },
            { name: 'jQuery', pattern: /jQuery\s+v(\d+\.\d+\.\d+)/i },
            { name: 'Angular', pattern: /angular[\/\s]+v?(\d+\.\d+\.\d+)/i },
            { name: 'React', pattern: /react[\/\s]+v?(\d+\.\d+\.\d+)/i },
            { name: 'Vue', pattern: /vue[\/\s]+v?(\d+\.\d+\.\d+)/i },
            { name: 'Bootstrap', pattern: /bootstrap[\/\s]+v?(\d+\.\d+\.\d+)/i },
            { name: 'Lodash', pattern: /lodash[\/\s]+v?(\d+\.\d+\.\d+)/i },
            { name: 'Moment.js', pattern: /moment[\/\s]+v?(\d+\.\d+\.\d+)/i }
        ];

        librarySignatures.forEach(({ name, pattern }) => {
            const match = pattern.exec(jsContent);
            if (match) {
                libraries.push({
                    name,
                    version: match[1],
                    url
                });
            }
        });

        return libraries;
    }

    /**
     * Get context around a match
     * @param {string} content - Full content
     * @param {number} index - Match index
     * @param {number} chars - Characters to include
     * @returns {string} Context
     */
    getContext(content, index, chars) {
        const start = Math.max(0, index - chars);
        const end = Math.min(content.length, index + chars);
        return '...' + content.substring(start, end).replace(/\s+/g, ' ') + '...';
    }

    /**
     * Truncate text 
     * @param {string} text - Text to truncate
     * @param {number} length - Max length
     * @returns {string} Truncated text
     */
    truncate(text, length) {
        if (text.length <= length) return text;
        return text.substring(0, length) + '...';
    }

    /**
     * Sanitize secret for display
     * @param {string} secret - Secret value
     * @returns {string} Sanitized display value
     */
    sanitizeSecret(secret) {
        if (secret.length <= 10) return secret;
        const visible = secret.substring(0, 6);
        return visible + '*'.repeat(Math.min(secret.length - 6, 20));
    }

    /**
     * Get all findings
     * @returns {Array} All findings
     */
    getFindings() {
        return this.findings;
    }
}

module.exports = SourceInspector;
