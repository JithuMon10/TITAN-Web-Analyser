/**
 * TITAN-Web Analyser - Website Structure Discovery Module
 * Handles URL crawling, link extraction, and site mapping
 */

const cheerio = require('cheerio');

/**
 * Structure Discovery Engine
 * Discovers and maps website structure including pages, resources, and endpoints
 */
class StructureDiscovery {
    constructor() {
        this.discoveredUrls = new Set();
        this.pageMap = new Map();
        this.resourceMap = new Map();
        this.endpoints = [];
        this.baseUrl = '';
        this.maxDepth = 5;
        this.options = {
            followExternalLinks: false,
            discoverHiddenPaths: true,
            parseJavaScript: true
        };
    }

    /**
     * Initialize discovery with target URL
     * @param {string} url - Target URL
     * @param {Object} options - Discovery options
     */
    initialize(url, options = {}) {
        this.baseUrl = new URL(url).origin;
        this.discoveredUrls.clear();
        this.pageMap.clear();
        this.resourceMap.clear();
        this.endpoints = [];
        this.options = { ...this.options, ...options };
    }

    /**
     * Extract all links from HTML content
     * @param {string} html - HTML content
     * @param {string} pageUrl - Current page URL
     * @returns {Object} Extracted links categorized by type
     */
    extractLinks(html, pageUrl) {
        const $ = cheerio.load(html);
        const links = {
            pages: [],
            scripts: [],
            stylesheets: [],
            images: [],
            forms: [],
            apiEndpoints: []
        };

        // Extract anchor links
        $('a[href]').each((_, el) => {
            const href = $(el).attr('href');
            const resolved = this.resolveUrl(href, pageUrl);
            if (resolved) {
                links.pages.push({
                    url: resolved,
                    text: $(el).text().trim().substring(0, 100),
                    isExternal: !resolved.startsWith(this.baseUrl)
                });
            }
        });

        // Extract script sources
        $('script[src]').each((_, el) => {
            const src = $(el).attr('src');
            const resolved = this.resolveUrl(src, pageUrl);
            if (resolved) {
                links.scripts.push({
                    url: resolved,
                    isExternal: !resolved.startsWith(this.baseUrl)
                });
            }
        });

        // Extract stylesheets
        $('link[rel="stylesheet"]').each((_, el) => {
            const href = $(el).attr('href');
            const resolved = this.resolveUrl(href, pageUrl);
            if (resolved) {
                links.stylesheets.push({
                    url: resolved,
                    isExternal: !resolved.startsWith(this.baseUrl)
                });
            }
        });

        // Extract images
        $('img[src]').each((_, el) => {
            const src = $(el).attr('src');
            const resolved = this.resolveUrl(src, pageUrl);
            if (resolved) {
                links.images.push({
                    url: resolved,
                    alt: $(el).attr('alt') || ''
                });
            }
        });

        // Extract forms and their actions
        $('form').each((_, el) => {
            const action = $(el).attr('action');
            const method = ($(el).attr('method') || 'GET').toUpperCase();
            const resolved = this.resolveUrl(action || pageUrl, pageUrl);

            const fields = [];
            $(el).find('input, textarea, select').each((_, field) => {
                const name = $(field).attr('name');
                const type = $(field).attr('type') || 'text';
                if (name) {
                    fields.push({ name, type });
                }
            });

            links.forms.push({
                url: resolved,
                method,
                fields
            });
        });

        // Extract inline JavaScript for API endpoints
        $('script:not([src])').each((_, el) => {
            const content = $(el).html();
            const apiPatterns = this.extractApiEndpoints(content);
            links.apiEndpoints.push(...apiPatterns);
        });

        return links;
    }

    /**
     * Extract API endpoints from JavaScript code
     * @param {string} jsContent - JavaScript content
     * @returns {Array} Discovered API endpoints
     */
    extractApiEndpoints(jsContent) {
        const endpoints = [];

        // Common API URL patterns
        const patterns = [
            // fetch() calls
            /fetch\s*\(\s*['"`]([^'"`]+)['"`]/g,
            // axios calls
            /axios\.(get|post|put|delete|patch)\s*\(\s*['"`]([^'"`]+)['"`]/g,
            // XMLHttpRequest
            /\.open\s*\(\s*['"`](GET|POST|PUT|DELETE)['"`]\s*,\s*['"`]([^'"`]+)['"`]/g,
            // jQuery AJAX
            /\$\.(ajax|get|post)\s*\(\s*['"`]([^'"`]+)['"`]/g,
            // API URL patterns
            /['"`](\/api\/[^'"`]+)['"`]/g,
            /['"`](https?:\/\/[^'"`]*\/api\/[^'"`]+)['"`]/g,
            // REST endpoints
            /['"`](\/v\d+\/[^'"`]+)['"`]/g
        ];

        patterns.forEach(pattern => {
            let match;
            while ((match = pattern.exec(jsContent)) !== null) {
                const url = match[2] || match[1];
                if (url && !url.includes('${') && url.length < 200) {
                    endpoints.push({
                        url: url,
                        source: 'javascript',
                        pattern: pattern.source.substring(0, 30)
                    });
                }
            }
        });

        return endpoints;
    }

    /**
     * Extract hardcoded strings that might be endpoints
     * @param {string} content - Content to analyze
     * @returns {Array} Potential endpoints
     */
    extractPotentialEndpoints(content) {
        const potentialEndpoints = [];

        // URL-like strings
        const urlPattern = /['"`](\/[a-zA-Z0-9_\-\/]+)['"`]/g;
        let match;

        while ((match = urlPattern.exec(content)) !== null) {
            const path = match[1];
            // Filter out common non-endpoint paths
            if (!this.isIgnoredPath(path)) {
                potentialEndpoints.push({
                    path,
                    type: 'inferred'
                });
            }
        }

        return potentialEndpoints;
    }

    /**
     * Check if path should be ignored
     * @param {string} path - Path to check
     * @returns {boolean}
     */
    isIgnoredPath(path) {
        const ignoredPatterns = [
            /^\/(js|css|img|images|assets|static|fonts|icons)\//,
            /\.(js|css|png|jpg|jpeg|gif|svg|woff|woff2|ttf|eot|ico)$/,
            /^\/node_modules\//,
            /^\/\//
        ];
        return ignoredPatterns.some(pattern => pattern.test(path));
    }

    /**
     * Resolve relative URL to absolute URL
     * @param {string} href - URL to resolve
     * @param {string} base - Base URL
     * @returns {string|null} Resolved absolute URL
     */
    resolveUrl(href, base) {
        if (!href) return null;

        try {
            // Handle protocol-relative URLs
            if (href.startsWith('//')) {
                href = 'https:' + href;
            }

            // Handle data URLs and javascript:
            if (href.startsWith('data:') || href.startsWith('javascript:') || href.startsWith('#')) {
                return null;
            }

            const resolved = new URL(href, base);
            return resolved.href;
        } catch (e) {
            return null;
        }
    }

    /**
     * Analyze page metadata
     * @param {string} html - HTML content
     * @returns {Object} Page metadata
     */
    analyzePageMetadata(html) {
        const $ = cheerio.load(html);

        return {
            title: $('title').text().trim(),
            description: $('meta[name="description"]').attr('content') || '',
            robots: $('meta[name="robots"]').attr('content') || '',
            canonical: $('link[rel="canonical"]').attr('href') || '',
            generator: $('meta[name="generator"]').attr('content') || '',
            viewport: $('meta[name="viewport"]').attr('content') || '',
            csrfTokens: this.findCsrfTokens($),
            securityHeaders: this.findSecurityMetaTags($)
        };
    }

    /**
     * Find CSRF tokens in the page
     * @param {Object} $ - Cheerio instance
     * @returns {Array} Found CSRF tokens
     */
    findCsrfTokens($) {
        const tokens = [];

        // Common CSRF token patterns
        const csrfSelectors = [
            'input[name="csrf_token"]',
            'input[name="_csrf"]',
            'input[name="csrfmiddlewaretoken"]',
            'input[name="authenticity_token"]',
            'input[name="_token"]',
            'meta[name="csrf-token"]',
            'meta[name="csrf_token"]'
        ];

        csrfSelectors.forEach(selector => {
            $(selector).each((_, el) => {
                const value = $(el).attr('value') || $(el).attr('content');
                if (value) {
                    tokens.push({
                        selector,
                        value: value.substring(0, 20) + '...',
                        length: value.length
                    });
                }
            });
        });

        return tokens;
    }

    /**
     * Find security-related meta tags
     * @param {Object} $ - Cheerio instance
     * @returns {Object} Security meta tags
     */
    findSecurityMetaTags($) {
        return {
            csp: $('meta[http-equiv="Content-Security-Policy"]').attr('content') || null,
            xFrameOptions: $('meta[http-equiv="X-Frame-Options"]').attr('content') || null,
            xContentTypeOptions: $('meta[http-equiv="X-Content-Type-Options"]').attr('content') || null
        };
    }

    /**
     * Detect client-side routing patterns
     * @param {string} html - HTML content
     * @param {string} jsContent - JavaScript content
     * @returns {Object} Detected routes
     */
    detectClientRoutes(html, jsContent = '') {
        const routes = {
            react: [],
            vue: [],
            angular: [],
            vanilla: []
        };

        // React Router patterns
        const reactRoutes = jsContent.match(/path\s*[:=]\s*['"`]([^'"`]+)['"`]/g) || [];
        reactRoutes.forEach(match => {
            const path = match.match(/['"`]([^'"`]+)['"`]/);
            if (path) routes.react.push(path[1]);
        });

        // Vue Router patterns
        const vueRoutes = jsContent.match(/path\s*:\s*['"`]([^'"`]+)['"`]/g) || [];
        vueRoutes.forEach(match => {
            const path = match.match(/['"`]([^'"`]+)['"`]/);
            if (path) routes.vue.push(path[1]);
        });

        // Angular routes
        const angularRoutes = jsContent.match(/path\s*:\s*['"`]([^'"`]+)['"`]\s*,\s*component/g) || [];
        angularRoutes.forEach(match => {
            const path = match.match(/path\s*:\s*['"`]([^'"`]+)['"`]/);
            if (path) routes.angular.push(path[1]);
        });

        // Hash-based routing
        const hashRoutes = jsContent.match(/location\.hash\s*[=!]=\s*['"`]#([^'"`]+)['"`]/g) || [];
        hashRoutes.forEach(match => {
            const path = match.match(/['"`]#([^'"`]+)['"`]/);
            if (path) routes.vanilla.push('#' + path[1]);
        });

        return routes;
    }

    /**
     * Common directory paths to check
     * @returns {Array} Common paths
     */
    getCommonPaths() {
        return [
            '/admin', '/administrator', '/admin.php', '/admin.html',
            '/login', '/signin', '/auth', '/authenticate',
            '/api', '/api/v1', '/api/v2', '/graphql',
            '/dashboard', '/panel', '/control',
            '/wp-admin', '/wp-login.php', '/wordpress',
            '/phpmyadmin', '/pma',
            '/backup', '/backups', '/bak',
            '/config', '/configuration', '/settings',
            '/debug', '/test', '/dev', '/staging',
            '/uploads', '/upload', '/files', '/documents',
            '/private', '/hidden', '/secret',
            '/robots.txt', '/sitemap.xml', '/humans.txt',
            '/.git', '/.env', '/.htaccess',
            '/swagger', '/swagger-ui', '/api-docs',
            '/graphiql', '/altair',
            '/health', '/healthcheck', '/status',
            '/metrics', '/prometheus',
            '/console', '/shell', '/terminal'
        ];
    }

    /**
     * Generate site structure tree
     * @returns {Object} Site structure
     */
    generateSiteMap() {
        const siteMap = {
            baseUrl: this.baseUrl,
            totalPages: this.pageMap.size,
            totalResources: this.resourceMap.size,
            totalEndpoints: this.endpoints.length,
            pages: Array.from(this.pageMap.entries()).map(([url, data]) => ({
                url,
                ...data
            })),
            resources: {
                scripts: Array.from(this.resourceMap.entries())
                    .filter(([_, data]) => data.type === 'script')
                    .map(([url, data]) => ({ url, ...data })),
                stylesheets: Array.from(this.resourceMap.entries())
                    .filter(([_, data]) => data.type === 'stylesheet')
                    .map(([url, data]) => ({ url, ...data })),
                images: Array.from(this.resourceMap.entries())
                    .filter(([_, data]) => data.type === 'image')
                    .map(([url, data]) => ({ url, ...data }))
            },
            endpoints: this.endpoints,
            discoveredAt: new Date().toISOString()
        };

        return siteMap;
    }

    /**
     * Process fetched page content
     * @param {string} url - Page URL
     * @param {string} html - HTML content
     * @returns {Object} Processed page data
     */
    processPage(url, html) {
        const links = this.extractLinks(html, url);
        const metadata = this.analyzePageMetadata(html);

        // Store page data
        this.pageMap.set(url, {
            metadata,
            linksCount: links.pages.length,
            formsCount: links.forms.length,
            hasScripts: links.scripts.length > 0
        });

        // Store resources
        links.scripts.forEach(script => {
            this.resourceMap.set(script.url, { type: 'script', ...script });
        });
        links.stylesheets.forEach(css => {
            this.resourceMap.set(css.url, { type: 'stylesheet', ...css });
        });
        links.images.forEach(img => {
            this.resourceMap.set(img.url, { type: 'image', ...img });
        });

        // Store API endpoints
        this.endpoints.push(...links.apiEndpoints);
        this.endpoints.push(...links.forms.map(f => ({
            url: f.url,
            method: f.method,
            type: 'form',
            fields: f.fields
        })));

        // Mark URL as discovered
        this.discoveredUrls.add(url);

        // Get new URLs to crawl
        const newUrls = links.pages
            .filter(link => !link.isExternal || this.options.followExternalLinks)
            .filter(link => !this.discoveredUrls.has(link.url))
            .map(link => link.url);

        return {
            url,
            metadata,
            links,
            newUrls
        };
    }

    /**
     * Get discovery statistics
     * @returns {Object} Statistics
     */
    getStatistics() {
        return {
            pagesDiscovered: this.pageMap.size,
            resourcesFound: this.resourceMap.size,
            endpointsIdentified: this.endpoints.length,
            scriptsAnalyzed: Array.from(this.resourceMap.values())
                .filter(r => r.type === 'script').length,
            formsFound: this.endpoints.filter(e => e.type === 'form').length,
            externalResources: Array.from(this.resourceMap.values())
                .filter(r => r.isExternal).length
        };
    }
}

module.exports = StructureDiscovery;
