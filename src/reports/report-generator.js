/**
 * TITAN-Web Analyser - Report Generator Module
 * Generates PDF and HTML reports from analysis results
 */

const PDFDocument = require('pdfkit');
const fs = require('fs');
const path = require('path');

/**
 * Report Generator
 * Creates professional security assessment reports
 */
class ReportGenerator {
    constructor() {
        this.templates = {
            executive: 'Executive Summary',
            technical: 'Technical Report',
            full: 'Full Assessment Report'
        };
    }

    /**
     * Generate PDF report
     * @param {Object} results - Analysis results
     * @param {string} outputPath - Output file path
     * @param {Object} options - Report options
     */
    async generatePDFReport(results, outputPath, options = {}) {
        return new Promise((resolve, reject) => {
            try {
                const doc = new PDFDocument({
                    size: 'A4',
                    margins: { top: 50, bottom: 50, left: 50, right: 50 },
                    info: {
                        Title: 'TITAN-Web Analyser Security Report',
                        Author: 'TITAN Security Team',
                        Subject: `Security Assessment: ${results.target}`,
                        Keywords: 'security, vulnerability, web application'
                    }
                });

                const stream = fs.createWriteStream(outputPath);
                doc.pipe(stream);

                // Cover Page
                this.addCoverPage(doc, results);

                // Table of Contents
                doc.addPage();
                this.addTableOfContents(doc);

                // Executive Summary
                doc.addPage();
                this.addExecutiveSummary(doc, results);

                // Risk Assessment
                doc.addPage();
                this.addRiskAssessment(doc, results);

                // Detailed Findings
                doc.addPage();
                this.addDetailedFindings(doc, results);

                // Recommendations
                doc.addPage();
                this.addRecommendations(doc, results);

                // Appendix
                doc.addPage();
                this.addAppendix(doc, results);

                doc.end();

                stream.on('finish', () => {
                    resolve({ success: true, path: outputPath });
                });

                stream.on('error', (err) => {
                    reject(err);
                });

            } catch (error) {
                reject(error);
            }
        });
    }

    /**
     * Add cover page
     * @param {PDFDocument} doc - PDF document
     * @param {Object} results - Analysis results
     */
    addCoverPage(doc, results) {
        // Background
        doc.rect(0, 0, doc.page.width, doc.page.height).fill('#0a0e17');

        // Logo/Title
        doc.fontSize(42)
            .fillColor('#3b82f6')
            .text('🛡️ TITAN', 50, 200, { align: 'center' });

        doc.fontSize(24)
            .fillColor('#e4e8f0')
            .text('Web Analyser', 50, 260, { align: 'center' });

        doc.fontSize(18)
            .fillColor('#8892a6')
            .text('Security Assessment Report', 50, 310, { align: 'center' });

        // Target info
        doc.fontSize(14)
            .fillColor('#e4e8f0')
            .text(`Target: ${results.target}`, 50, 400, { align: 'center' });

        doc.text(`Assessment Date: ${new Date(results.startTime).toLocaleDateString()}`, 50, 430, { align: 'center' });

        // Risk score badge
        const riskScore = results.vulnerabilities?.riskScore || { level: 'Unknown', score: 0 };
        const riskColors = {
            'Critical': '#ef4444',
            'High': '#f97316',
            'Medium': '#eab308',
            'Low': '#22c55e',
            'Minimal': '#06b6d4'
        };

        doc.fontSize(16)
            .fillColor(riskColors[riskScore.level] || '#8892a6')
            .text(`Overall Risk: ${riskScore.level}`, 50, 500, { align: 'center' });

        // Footer
        doc.fontSize(10)
            .fillColor('#5a6478')
            .text('CONFIDENTIAL - For Authorized Use Only', 50, 750, { align: 'center' });
    }

    /**
     * Add table of contents
     * @param {PDFDocument} doc - PDF document
     */
    addTableOfContents(doc) {
        doc.fontSize(24)
            .fillColor('#3b82f6')
            .text('Table of Contents', 50, 50);

        doc.moveDown();

        const sections = [
            { title: 'Executive Summary', page: 3 },
            { title: 'Risk Assessment', page: 4 },
            { title: 'Detailed Findings', page: 5 },
            { title: 'Recommendations', page: 6 },
            { title: 'Appendix', page: 7 }
        ];

        doc.fontSize(12).fillColor('#e4e8f0');

        sections.forEach(section => {
            doc.text(`${section.title}`, { continued: true })
                .text(`  ${'.'repeat(50)}  ${ section.page }`, { align: 'right' });
            doc.moveDown(0.5);
        });
    }

    /**
     * Add executive summary
     * @param {PDFDocument} doc - PDF document
     * @param {Object} results - Analysis results
     */
    addExecutiveSummary(doc, results) {
        doc.fontSize(24)
           .fillColor('#3b82f6')
           .text('Executive Summary', 50, 50);

        doc.moveDown();

        const summary = results.vulnerabilities?.summary || { total: 0, bySeverity: {} };
        const riskScore = results.vulnerabilities?.riskScore || { level: 'Unknown' };

        doc.fontSize(12)
           .fillColor('#e4e8f0')
           .text(`A comprehensive security assessment was conducted on ${ results.target }. `, { continued: true })
           .text(`The analysis identified ${ summary.total } potential security issues.`);

        doc.moveDown();

        doc.text('Key Findings:');
        doc.moveDown(0.5);

        const severityLabels = [
            { key: 'critical', label: 'Critical', color: '#ef4444' },
            { key: 'high', label: 'High', color: '#f97316' },
            { key: 'medium', label: 'Medium', color: '#eab308' },
            { key: 'low', label: 'Low', color: '#22c55e' },
            { key: 'info', label: 'Informational', color: '#06b6d4' }
        ];

        severityLabels.forEach(({ key, label, color }) => {
            const count = summary.bySeverity?.[key] || 0;
            doc.fillColor(color)
               .text(`• ${ label }: ${ count } issue(s)`);
        });

        doc.moveDown();
        doc.fillColor('#e4e8f0')
           .text(`Overall Risk Level: ${ riskScore.level }`);
    }

    /**
     * Add risk assessment
     * @param {PDFDocument} doc - PDF document
     * @param {Object} results - Analysis results
     */
    addRiskAssessment(doc, results) {
        doc.fontSize(24)
           .fillColor('#3b82f6')
           .text('Risk Assessment', 50, 50);

        doc.moveDown();

        const riskScore = results.vulnerabilities?.riskScore || {};
        const summary = results.vulnerabilities?.summary || {};

        doc.fontSize(12)
           .fillColor('#e4e8f0')
           .text('Risk Score Calculation:');

        doc.moveDown(0.5);
        doc.text(`Total Risk Score: ${ riskScore.score || 0 }`);
        doc.text(`Risk Level: ${ riskScore.level || 'Unknown' }`);
        doc.text(`Total Findings: ${ riskScore.findingsCount || 0 }`);

        doc.moveDown();
        doc.text('Findings by Category:');
        doc.moveDown(0.5);

        if (summary.byCategory) {
            Object.entries(summary.byCategory).forEach(([category, count]) => {
                doc.text(`• ${ category }: ${ count } finding(s)`);
            });
        }
    }

    /**
     * Add detailed findings
     * @param {PDFDocument} doc - PDF document
     * @param {Object} results - Analysis results
     */
    addDetailedFindings(doc, results) {
        doc.fontSize(24)
           .fillColor('#3b82f6')
           .text('Detailed Findings', 50, 50);

        doc.moveDown();

        const findings = results.vulnerabilities?.findings || [];
        const topFindings = findings.slice(0, 10);

        if (topFindings.length === 0) {
            doc.fontSize(12)
               .fillColor('#e4e8f0')
               .text('No security findings were identified during this assessment.');
            return;
        }

        const severityColors = {
            critical: '#ef4444',
            high: '#f97316',
            medium: '#eab308',
            low: '#22c55e',
            info: '#06b6d4'
        };

        topFindings.forEach((finding, index) => {
            if (doc.y > 700) {
                doc.addPage();
            }

            doc.fontSize(14)
               .fillColor(severityColors[finding.severity] || '#8892a6')
               .text(`${ index + 1}.[${ finding.severity.toUpperCase() }] ${ finding.title } `);

            doc.fontSize(10)
               .fillColor('#8892a6')
               .text(`Location: ${ finding.location || 'N/A' } `);

            doc.fontSize(11)
               .fillColor('#e4e8f0')
               .text(finding.description || '');

            if (finding.evidence) {
                doc.fontSize(9)
                   .fillColor('#5a6478')
                   .text(`Evidence: ${ finding.evidence } `);
            }

            doc.moveDown();
        });

        if (findings.length > 10) {
            doc.fontSize(10)
               .fillColor('#8892a6')
               .text(`... and ${ findings.length - 10 } more findings(see appendix)`);
        }
    }

    /**
     * Add recommendations
     * @param {PDFDocument} doc - PDF document
     * @param {Object} results - Analysis results
     */
    addRecommendations(doc, results) {
        doc.fontSize(24)
           .fillColor('#3b82f6')
           .text('Recommendations', 50, 50);

        doc.moveDown();

        const findings = results.vulnerabilities?.findings || [];
        const criticalHigh = findings.filter(f => 
            f.severity === 'critical' || f.severity === 'high'
        ).slice(0, 5);

        doc.fontSize(12)
           .fillColor('#e4e8f0')
           .text('Priority Recommendations:');

        doc.moveDown(0.5);

        if (criticalHigh.length === 0) {
            doc.text('No critical or high severity issues require immediate attention.');
        } else {
            criticalHigh.forEach((finding, index) => {
                doc.fillColor('#e4e8f0')
                   .text(`${ index + 1 }. ${ finding.title } `);
                
                if (finding.remediation) {
                    doc.fontSize(10)
                       .fillColor('#8892a6')
                       .text(`   Remediation: ${ finding.remediation } `);
                }
                
                doc.moveDown(0.5);
            });
        }

        doc.moveDown();
        doc.fontSize(12)
           .fillColor('#e4e8f0')
           .text('General Recommendations:');

        doc.moveDown(0.5);
        const generalRecs = [
            'Implement a Content Security Policy (CSP) to prevent XSS attacks',
            'Ensure all cookies have Secure, HttpOnly, and SameSite attributes',
            'Remove sensitive data from client-side code and console logs',
            'Regularly update all third-party libraries and dependencies',
            'Conduct regular security assessments and penetration testing'
        ];

        generalRecs.forEach(rec => {
            doc.fontSize(10)
               .fillColor('#8892a6')
               .text(`• ${ rec } `);
        });
    }

    /**
     * Add appendix
     * @param {PDFDocument} doc - PDF document
     * @param {Object} results - Analysis results
     */
    addAppendix(doc, results) {
        doc.fontSize(24)
           .fillColor('#3b82f6')
           .text('Appendix', 50, 50);

        doc.moveDown();

        // Analysis Statistics
        doc.fontSize(14)
           .fillColor('#e4e8f0')
           .text('Analysis Statistics');

        doc.moveDown(0.5);

        const stats = results.statistics || {};
        
        doc.fontSize(10).fillColor('#8892a6');

        if (stats.structure) {
            doc.text(`Pages Discovered: ${ stats.structure.pagesDiscovered || 0 } `);
            doc.text(`Resources Found: ${ stats.structure.resourcesFound || 0 } `);
            doc.text(`Endpoints Identified: ${ stats.structure.endpointsIdentified || 0 } `);
        }

        if (stats.network) {
            doc.moveDown(0.5);
            doc.text(`Network Requests: ${ stats.network.totalRequests || 0 } `);
            doc.text(`Third - Party Domains: ${ stats.network.thirdPartyDomains || 0 } `);
        }

        doc.moveDown();
        doc.fontSize(10)
           .fillColor('#5a6478')
           .text(`Report generated on ${ new Date().toISOString() } `);
        doc.text('TITAN-Web Analyser - For Authorized Use Only');
    }

    /**
     * Generate HTML report
     * @param {Object} results - Analysis results
     * @returns {string} HTML content
     */
    generateHTMLReport(results) {
        // Use the HTML generation from analysis-engine
        const AnalysisEngine = require('./analysis-engine');
        const engine = new AnalysisEngine();
        return engine.generateHtmlReport(results);
    }

    /**
     * Generate JSON export
     * @param {Object} results - Analysis results
     * @returns {string} JSON string
     */
    generateJSONExport(results) {
        return JSON.stringify(results, null, 2);
    }
}

module.exports = ReportGenerator;
