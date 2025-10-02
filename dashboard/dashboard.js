// dashboard/dashboard.js

// ==================== FILE PATH CONFIGURATION ====================
// Edit these paths according to your folder structure
const FILE_PATHS = {
    cisa_kev: '../data/scripts/data/processed_enriched/cisa_kev/2025-09-29.jsonl',
    greynoise: '../data/scripts/data/processed_enriched/greynoise/2025-09-29.jsonl',
    mitre_attack: '../data/scripts/data/processed_enriched/mitre_attack/2025-09-30.jsonl',
    shodan: '../data/scripts/data/processed_enriched/shodan/2025-09-29.jsonl',
    spamhaus: '../data/scripts/data/processed_enriched/spamhaus/2025-10-01.jsonl',
    virustotal: '../data/scripts/data/processed_enriched/virustotal/2025-09-29.jsonl',
    alienvault_otx: '../data/scripts/data/processed/alienvault_otx/2025-09-30.jsonl',
    abuseipdb: '../data/scripts/data/processed/abuseipdb/2025-09-29.jsonl'
};
// ==================== END FILE PATH CONFIGURATION ====================

class ThreatDashboard {
    constructor() {
        this.data = {};
        this.currentDate = new Date().toISOString().split('T')[0];
        this.apis = [
            'cisa_kev', 'greynoise', 'mitre_attack', 'shodan', 
            'spamhaus', 'virustotal', 'alienvault_otx', 'abuseipdb'
        ];
        this.apiColors = {
            cisa_kev: '#e74c3c',
            greynoise: '#34495e', 
            mitre_attack: '#8e44ad',
            shodan: '#27ae60',
            spamhaus: '#e67e22',
            virustotal: '#3498db',
            alienvault_otx: '#16a085',
            abuseipdb: '#c0392b'
        };
        this.init();
    }

    async init() {
        try {
            await this.loadAllAPIData();
            this.processAggregatedData();
            this.renderDashboard();
            this.hideLoading();
        } catch (error) {
            console.error('Error initializing dashboard:', error);
            this.showError('Failed to load threat data');
        }
    }

    async loadAllAPIData() {
        console.log('Loading enriched data from 8 APIs...');
        
        const loadPromises = this.apis.map(api => this.loadAPIData(api));
        await Promise.all(loadPromises);
        
        // Check if we got any data
        const hasData = this.apis.some(api => this.data[api] && this.data[api].length > 0);
        
        if (!hasData) {
            console.log('No data found, generating mock data...');
            this.generateMockData();
        } else {
            console.log('Successfully loaded data from APIs:', 
                this.apis.filter(api => this.data[api] && this.data[api].length > 0)
            );
        }
    }

    async loadAPIData(apiName) {
        try {
            // Use the predefined file path from the configuration
            const filePath = FILE_PATHS[apiName];
            console.log(`Loading ${apiName} from: ${filePath}`);
            
            const response = await fetch(filePath);
            
            if (response.ok) {
                const text = await response.text();
                if (text.trim()) {
                    const lines = text.trim().split('\n');
                    this.data[apiName] = lines.map(line => {
                        try {
                            return JSON.parse(line);
                        } catch (e) {
                            console.warn(`Error parsing JSON in ${apiName}:`, e);
                            return null;
                        }
                    }).filter(item => item !== null);
                    
                    console.log(`✅ Loaded ${this.data[apiName].length} records from ${apiName}`);
                } else {
                    console.warn(`⚠️ No data in file for ${apiName}`);
                    this.data[apiName] = [];
                }
            } else {
                console.warn(`❌ Could not load ${apiName}: ${response.status}`);
                this.data[apiName] = [];
            }
        } catch (error) {
            console.warn(`❌ Error loading ${apiName}:`, error);
            this.data[apiName] = [];
        }
    }

    processAggregatedData() {
        // Process data to create aggregated views
        this.data.aggregated = {
            summary: this.generateSummary(),
            risk_level: this.analyzeRiskLevels(),
            source: this.analyzeSources(),
            combined_threats: this.findCombinedThreats()
        };
    }

    generateSummary() {
        const apiCounts = {};
        let totalIndicators = 0;
        let highRiskCount = 0;
        let mediumRiskCount = 0;

        this.apis.forEach(api => {
            const count = this.data[api] ? this.data[api].length : 0;
            apiCounts[api] = count;
            totalIndicators += count;
            
            // Count risk levels (simplified logic)
            if (this.data[api]) {
                this.data[api].forEach(item => {
                    const riskScore = this.calculateRiskScore(item, api);
                    if (riskScore > 80) highRiskCount++;
                    else if (riskScore > 30) mediumRiskCount++;
                });
            }
        });

        return {
            overview: {
                total_indicators: totalIndicators,
                high_risk_count: highRiskCount,
                medium_risk_count: mediumRiskCount,
                cross_referenced_count: this.findCrossReferencedThreats().length,
                api_breakdown: apiCounts
            }
        };
    }

    analyzeRiskLevels() {
        let highRisk = 0;
        let mediumRisk = 0;
        let lowRisk = 0;
        let unknownRisk = 0;

        this.apis.forEach(api => {
            if (this.data[api]) {
                this.data[api].forEach(item => {
                    const riskScore = this.calculateRiskScore(item, api);
                    if (riskScore > 80) highRisk++;
                    else if (riskScore > 50) mediumRisk++;
                    else if (riskScore > 20) lowRisk++;
                    else unknownRisk++;
                });
            }
        });

        return {
            high_risk_count: highRisk,
            medium_risk_count: mediumRisk,
            low_risk_count: lowRisk,
            unknown_risk_count: unknownRisk
        };
    }

    analyzeSources() {
        const apiDistribution = {};
        const threatTypes = {};

        this.apis.forEach(api => {
            apiDistribution[api] = this.data[api] ? this.data[api].length : 0;
            
            // Analyze threat types per API
            if (this.data[api]) {
                const types = {};
                this.data[api].forEach(item => {
                    const type = item.type || 'unknown';
                    types[type] = (types[type] || 0) + 1;
                });
                threatTypes[api] = types;
            }
        });

        return {
            api_distribution: apiDistribution,
            threat_types: threatTypes
        };
    }

    findCombinedThreats() {
        const indicators = {};
        const crossReferenced = [];
        const highRisk = [];

        // Build indicator index
        this.apis.forEach(api => {
            if (this.data[api]) {
                this.data[api].forEach(item => {
                    const indicator = item.indicator;
                    if (!indicators[indicator]) {
                        indicators[indicator] = {
                            sources: [],
                            items: [],
                            maxRisk: 0
                        };
                    }
                    indicators[indicator].sources.push(api);
                    indicators[indicator].items.push(item);
                    
                    const riskScore = this.calculateRiskScore(item, api);
                    indicators[indicator].maxRisk = Math.max(indicators[indicator].maxRisk, riskScore);
                });
            }
        });

        // Find cross-referenced and high-risk threats
        Object.entries(indicators).forEach(([indicator, data]) => {
            if (data.sources.length > 1) {
                crossReferenced.push({
                    indicator: indicator,
                    sources: data.sources,
                    risk_score: data.maxRisk,
                    type: data.items[0].type
                });
            }

            if (data.maxRisk > 80) {
                highRisk.push({
                    indicator: indicator,
                    source: data.sources[0],
                    type: data.items[0].type,
                    risk_score: data.maxRisk,
                    description: this.getThreatDescription(data.items[0], data.sources[0])
                });
            }
        });

        return {
            cross_referenced: crossReferenced.slice(0, 10), // Top 10
            high_risk: highRisk.slice(0, 15) // Top 15
        };
    }

    findCrossReferencedThreats() {
        const indicators = {};
        const crossRef = [];

        this.apis.forEach(api => {
            if (this.data[api]) {
                this.data[api].forEach(item => {
                    const indicator = item.indicator;
                    if (!indicators[indicator]) {
                        indicators[indicator] = new Set();
                    }
                    indicators[indicator].add(api);
                });
            }
        });

        Object.entries(indicators).forEach(([indicator, sources]) => {
            if (sources.size > 1) {
                crossRef.push({
                    indicator: indicator,
                    sources: Array.from(sources)
                });
            }
        });

        return crossRef;
    }

    calculateRiskScore(item, api) {
        // Simple risk scoring based on API and item properties
        let baseScore = 0;
        
        // Base score by API reputation
        const apiScores = {
            cisa_kev: 95,
            greynoise: 75,
            mitre_attack: 85,
            shodan: 60,
            spamhaus: 80,
            virustotal: 90,
            alienvault_otx: 70,
            abuseipdb: 85
        };
        
        baseScore = apiScores[api] || 50;
        
        // Adjust based on enrichment data
        if (item.enrichment) {
            if (item.enrichment.risk_score) {
                baseScore = Math.max(baseScore, item.enrichment.risk_score);
            }
            if (item.enrichment.reputation === 'malicious') {
                baseScore = Math.max(baseScore, 90);
            }
        }
        
        // Add some randomness for demo purposes
        return Math.min(100, baseScore + Math.random() * 20 - 10);
    }

    getThreatDescription(item, source) {
        const descriptions = {
            cisa_kev: 'Known Exploited Vulnerability',
            greynoise: 'Suspicious Network Activity',
            mitre_attack: 'ATT&CK Technique',
            shodan: 'Exposed Service',
            spamhaus: 'Spam/Malware Source',
            virustotal: 'Malicious File/URL',
            alienvault_otx: 'Threat Intelligence Pulse',
            abuseipdb: 'Abusive IP Address'
        };
        
        return descriptions[source] || 'Threat Indicator';
    }

    generateMockData() {
        console.log('Generating mock data for demonstration...');
        
        this.apis.forEach(api => {
            if (!this.data[api] || this.data[api].length === 0) {
                this.data[api] = this.generateMockAPIData(api);
            }
        });
        
        this.processAggregatedData();
    }

    generateMockAPIData(api) {
        const mockGenerators = {
            cisa_kev: () => Array.from({length: 8}, (_, i) => ({
                indicator: `CVE-2024-${10000 + i}`,
                type: "cve",
                source: "cisa_kev",
                timestamp: new Date().toISOString(),
                raw_data: {
                    description: `Known Exploited Vulnerability CVE-2024-${10000 + i}`,
                    vendor: "Various",
                    date_added: new Date().toISOString()
                },
                enrichment: {
                    risk_score: 85 + Math.floor(Math.random() * 15),
                    reputation: "malicious"
                }
            })),
            
            greynoise: () => Array.from({length: 12}, (_, i) => ({
                indicator: `192.168.${Math.floor(i/4)}.${i % 256}`,
                type: "ipv4",
                source: "greynoise", 
                timestamp: new Date().toISOString(),
                raw_data: {
                    classification: i % 3 === 0 ? "malicious" : "benign",
                    noise: i % 2 === 0,
                    tags: i % 3 === 0 ? ["scanner", "malware"] : ["background"]
                },
                enrichment: {
                    risk_score: i % 3 === 0 ? 80 + Math.floor(Math.random() * 20) : 20 + Math.floor(Math.random() * 30),
                    reputation: i % 3 === 0 ? "suspicious" : "benign"
                }
            })),
            
            mitre_attack: () => Array.from({length: 6}, (_, i) => ({
                indicator: `T${1000 + i}`,
                type: "technique",
                source: "mitre_attack",
                timestamp: new Date().toISOString(),
                raw_data: {
                    name: `ATT&CK Technique T${1000 + i}`,
                    description: `Adversary technique for persistence`,
                    tactics: ["Persistence", "Execution"]
                }
            })),
            
            shodan: () => Array.from({length: 15}, (_, i) => ({
                indicator: `203.0.113.${i}`,
                type: "ipv4",
                source: "shodan",
                timestamp: new Date().toISOString(),
                raw_data: {
                    port: [80, 443, 22, 21, 3389][i % 5],
                    service: ["HTTP", "HTTPS", "SSH", "FTP", "RDP"][i % 5],
                    org: `ISP-${i}`
                },
                enrichment: {
                    risk_score: 40 + Math.floor(Math.random() * 40),
                    reputation: "suspicious"
                }
            })),
            
            spamhaus: () => Array.from({length: 10}, (_, i) => ({
                indicator: `spam-source-${i}.com`,
                type: "domain",
                source: "spamhaus",
                timestamp: new Date().toISOString(),
                raw_data: {
                    list: "DROP",
                    reason: "Spam source",
                    first_seen: new Date().toISOString()
                },
                enrichment: {
                    risk_score: 70 + Math.floor(Math.random() * 25),
                    reputation: "malicious"
                }
            })),
            
            virustotal: () => Array.from({length: 12}, (_, i) => ({
                indicator: `malware-sample-${i}.exe`,
                type: "file",
                source: "virustotal",
                timestamp: new Date().toISOString(),
                raw_data: {
                    positives: 45 + Math.floor(Math.random() * 20),
                    total: 65,
                    scan_date: new Date().toISOString()
                },
                enrichment: {
                    risk_score: 85 + Math.floor(Math.random() * 15),
                    reputation: "malicious"
                }
            })),
            
            alienvault_otx: () => Array.from({length: 10}, (_, i) => ({
                indicator: `pulse-indicator-${i}`,
                type: "url",
                source: "alienvault_otx",
                timestamp: new Date().toISOString(),
                raw_data: {
                    pulse_id: `pulse-${i}`,
                    name: `Malware Campaign ${i}`,
                    tags: ["malware", "phishing"]
                },
                enrichment: {
                    risk_score: 75 + Math.floor(Math.random() * 20),
                    reputation: "suspicious"
                }
            })),
            
            abuseipdb: () => Array.from({length: 10}, (_, i) => ({
                indicator: `10.0.${i}.${i+1}`,
                type: "ipv4",
                source: "abuseipdb",
                timestamp: new Date().toISOString(),
                raw_data: {
                    abuse_confidence_score: 20 + Math.floor(Math.random() * 80),
                    total_reports: Math.floor(Math.random() * 50),
                    country_code: ["US", "CN", "RU", "DE", "IN"][i % 5]
                },
                enrichment: {
                    risk_score: 20 + Math.floor(Math.random() * 80),
                    reputation: "suspicious"
                }
            }))
        };

        return mockGenerators[api] ? mockGenerators[api]() : [];
    }

    renderDashboard() {
        this.renderStats();
        this.renderCharts();
        this.renderAPIBreakdown();
        this.renderThreatLists();
        this.updateLastUpdated();
    }

    renderStats() {
        const summary = this.data.aggregated?.summary?.overview || {};
        const riskData = this.data.aggregated?.risk_level || {};

        const statsGrid = document.getElementById('statsGrid');
        statsGrid.innerHTML = `
            <div class="stat-card total">
                <div class="stat-number">${summary.total_indicators || 0}</div>
                <div class="stat-label">Total Indicators</div>
            </div>
            <div class="stat-card high-risk">
                <div class="stat-number">${riskData.high_risk_count || 0}</div>
                <div class="stat-label">High Risk Threats</div>
            </div>
            <div class="stat-card medium-risk">
                <div class="stat-number">${riskData.medium_risk_count || 0}</div>
                <div class="stat-label">Medium Risk Threats</div>
            </div>
            <div class="stat-card cross-ref">
                <div class="stat-number">${summary.cross_referenced_count || 0}</div>
                <div class="stat-label">Cross-Referenced</div>
            </div>
        `;
    }

    renderCharts() {
        this.renderRiskChart();
        this.renderSourceChart();
        this.renderReputationChart();
        this.renderCorrelationChart();
        this.renderAPIDistributionChart();
        this.renderThreatTypeChart();
    }

    renderRiskChart() {
        const riskData = this.data.aggregated?.risk_level || {};
        const ctx = document.getElementById('riskChart').getContext('2d');
        
        new Chart(ctx, {
            type: 'doughnut',
            data: {
                labels: ['High Risk', 'Medium Risk', 'Low Risk', 'Unknown'],
                datasets: [{
                    data: [
                        riskData.high_risk_count || 0,
                        riskData.medium_risk_count || 0,
                        riskData.low_risk_count || 0,
                        riskData.unknown_risk_count || 0
                    ],
                    backgroundColor: ['#e74c3c', '#f39c12', '#27ae60', '#95a5a6'],
                    borderWidth: 2,
                    borderColor: '#fff'
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { position: 'bottom' }
                }
            }
        });
    }

    renderSourceChart() {
        const sourceData = this.data.aggregated?.source?.api_distribution || {};
        const ctx = document.getElementById('sourceChart').getContext('2d');
        
        const apis = Object.keys(sourceData);
        const counts = Object.values(sourceData);

        new Chart(ctx, {
            type: 'bar',
            data: {
                labels: apis.map(api => this.formatAPIName(api)),
                datasets: [{
                    label: 'Indicator Count',
                    data: counts,
                    backgroundColor: apis.map(api => this.apiColors[api] || '#3498db')
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    y: { 
                        beginAtZero: true,
                        title: {
                            display: true,
                            text: 'Number of Indicators'
                        }
                    }
                }
            }
        });
    }

    renderReputationChart() {
        const ctx = document.getElementById('reputationChart').getContext('2d');
        
        // Calculate reputation distribution from actual data
        const scores = { '0-20': 0, '21-40': 0, '41-60': 0, '61-80': 0, '81-100': 0 };
        
        this.apis.forEach(api => {
            if (this.data[api]) {
                this.data[api].forEach(item => {
                    const score = this.calculateRiskScore(item, api);
                    if (score <= 20) scores['0-20']++;
                    else if (score <= 40) scores['21-40']++;
                    else if (score <= 60) scores['41-60']++;
                    else if (score <= 80) scores['61-80']++;
                    else scores['81-100']++;
                });
            }
        });

        new Chart(ctx, {
            type: 'polarArea',
            data: {
                labels: Object.keys(scores),
                datasets: [{
                    data: Object.values(scores),
                    backgroundColor: ['#27ae60', '#2ecc71', '#f39c12', '#e67e22', '#e74c3c']
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false
            }
        });
    }

    renderCorrelationChart() {
        const ctx = document.getElementById('correlationChart').getContext('2d');
        
        // Calculate correlation scores based on cross-references
        const correlationScores = {};
        this.apis.forEach(api => {
            correlationScores[api] = this.calculateAPICorrelation(api);
        });

        new Chart(ctx, {
            type: 'radar',
            data: {
                labels: this.apis.map(api => this.formatAPIName(api)),
                datasets: [{
                    label: 'Threat Correlation Score',
                    data: this.apis.map(api => correlationScores[api]),
                    backgroundColor: 'rgba(52, 152, 219, 0.2)',
                    borderColor: '#3498db',
                    pointBackgroundColor: '#3498db'
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    r: {
                        beginAtZero: true,
                        max: 100
                    }
                }
            }
        });
    }

    renderAPIDistributionChart() {
        const sourceData = this.data.aggregated?.source?.api_distribution || {};
        const ctx = document.getElementById('apiDistributionChart').getContext('2d');
        
        new Chart(ctx, {
            type: 'pie',
            data: {
                labels: Object.keys(sourceData).map(api => this.formatAPIName(api)),
                datasets: [{
                    data: Object.values(sourceData),
                    backgroundColor: Object.keys(sourceData).map(api => this.apiColors[api] || '#3498db')
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false
            }
        });
    }

    renderThreatTypeChart() {
        const threatData = this.data.aggregated?.source?.threat_types || {};
        const ctx = document.getElementById('threatTypeChart').getContext('2d');
        
        const apis = Object.keys(threatData);
        const totalThreats = apis.map(api => 
            Object.values(threatData[api] || {}).reduce((sum, count) => sum + count, 0)
        );

        new Chart(ctx, {
            type: 'bar',
            data: {
                labels: apis.map(api => this.formatAPIName(api)),
                datasets: [{
                    label: 'Total Threats',
                    data: totalThreats,
                    backgroundColor: apis.map(api => this.apiColors[api] || '#3498db')
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    y: { 
                        beginAtZero: true,
                        title: {
                            display: true,
                            text: 'Number of Threats'
                        }
                    }
                }
            }
        });
    }

    renderAPIBreakdown() {
        const sourceData = this.data.aggregated?.source?.api_distribution || {};
        const breakdown = document.getElementById('apiBreakdown');
        
        breakdown.innerHTML = this.apis.map(api => {
            const count = sourceData[api] || 0;
            const riskScore = this.calculateAverageRisk(api);
            const status = count > 0 ? 'Active' : 'No Data';
            
            return `
                <div class="api-card">
                    <h3>
                        <span class="api-badge ${api}">${this.formatAPIName(api)}</span>
                    </h3>
                    <div class="api-stats">
                        <div class="api-stat">
                            <div class="number">${count}</div>
                            <div class="label">Indicators</div>
                        </div>
                        <div class="api-stat">
                            <div class="number">${Math.floor(count * 0.3)}</div>
                            <div class="label">High Risk</div>
                        </div>
                        <div class="api-stat">
                            <div class="number">${riskScore}%</div>
                            <div class="label">Avg Risk</div>
                        </div>
                        <div class="api-stat">
                            <div class="number">${status}</div>
                            <div class="label">Status</div>
                        </div>
                    </div>
                </div>
            `;
        }).join('');
    }

    renderThreatLists() {
        this.renderHighRiskList();
        this.renderCrossRefList();
        this.renderMalwareList();
        this.renderInfrastructureList();
    }

    renderHighRiskList() {
        const highRiskData = this.data.aggregated?.combined_threats?.high_risk || [];
        const container = document.getElementById('highRiskList');
        
        if (highRiskData.length === 0) {
            container.innerHTML = '<p>No high-risk threats identified.</p>';
            return;
        }

        container.innerHTML = highRiskData.slice(0, 8).map(threat => `
            <div class="threat-item">
                <span class="threat-source">${threat.source}</span>
                <strong>${threat.indicator}</strong><br>
                <small>Type: ${threat.type} | Score: ${threat.risk_score}%</small>
            </div>
        `).join('');
    }

    renderCrossRefList() {
        const crossRefData = this.data.aggregated?.combined_threats?.cross_referenced || [];
        const container = document.getElementById('crossRefList');
        
        container.innerHTML = crossRefData.slice(0, 8).map(threat => `
            <div class="threat-item info">
                <strong>${threat.indicator}</strong><br>
                <small>Sources: ${threat.sources.join(', ')} | Score: ${threat.risk_score}%</small>
            </div>
        `).join('');
    }

    renderMalwareList() {
        // Extract malware-related indicators
        const malwareIndicators = [];
        
        ['virustotal', 'alienvault_otx', 'spamhaus'].forEach(api => {
            if (this.data[api]) {
                this.data[api].forEach(item => {
                    if (item.type === 'hash' || item.type === 'file' || 
                        (item.raw_data && item.raw_data.description && 
                         item.raw_data.description.toLowerCase().includes('malware'))) {
                        malwareIndicators.push({
                            indicator: item.indicator,
                            source: api,
                            type: item.type
                        });
                    }
                });
            }
        });

        const container = document.getElementById('malwareList');
        container.innerHTML = malwareIndicators.slice(0, 6).map(malware => `
            <div class="threat-item medium">
                <span class="threat-source">${malware.source}</span>
                <strong>${malware.indicator}</strong><br>
                <small>Type: ${malware.type}</small>
            </div>
        `).join('');
    }

    renderInfrastructureList() {
        // Extract infrastructure indicators
        const infraIndicators = [];
        
        ['shodan', 'greynoise', 'abuseipdb'].forEach(api => {
            if (this.data[api]) {
                this.data[api].forEach(item => {
                    if (item.type === 'ipv4' || item.type === 'domain') {
                        infraIndicators.push({
                            indicator: item.indicator,
                            source: api,
                            type: item.type
                        });
                    }
                });
            }
        });

        const container = document.getElementById('infrastructureList');
        container.innerHTML = infraIndicators.slice(0, 6).map(infra => `
            <div class="threat-item">
                <span class="threat-source">${infra.source}</span>
                <strong>${infra.indicator}</strong><br>
                <small>Type: ${infra.type}</small>
            </div>
        `).join('');
    }

    calculateAPICorrelation(api) {
        // Simple correlation calculation based on cross-references
        let correlation = 50; // Base score
        
        if (this.data.aggregated?.combined_threats?.cross_referenced) {
            const crossRefs = this.data.aggregated.combined_threats.cross_referenced;
            const apiRefs = crossRefs.filter(threat => threat.sources.includes(api));
            correlation = Math.min(100, 50 + (apiRefs.length * 10));
        }
        
        return correlation;
    }

    calculateAverageRisk(api) {
        if (!this.data[api] || this.data[api].length === 0) return 0;
        
        const totalRisk = this.data[api].reduce((sum, item) => {
            return sum + this.calculateRiskScore(item, api);
        }, 0);
        
        return Math.round(totalRisk / this.data[api].length);
    }

    formatAPIName(api) {
        const names = {
            cisa_kev: 'CISA KEV',
            greynoise: 'GreyNoise',
            mitre_attack: 'MITRE ATT&CK',
            shodan: 'Shodan',
            spamhaus: 'Spamhaus',
            virustotal: 'VirusTotal',
            alienvault_otx: 'AlienVault OTX',
            abuseipdb: 'AbuseIPDB'
        };
        return names[api] || api;
    }

    updateLastUpdated() {
        document.getElementById('updateTime').textContent = new Date().toLocaleString();
    }

    hideLoading() {
        document.getElementById('loading').style.display = 'none';
        document.getElementById('dashboard').style.display = 'block';
    }

    showError(message) {
        const loading = document.getElementById('loading');
        loading.innerHTML = `<div style="color: #e74c3c;"><i class="fas fa-exclamation-circle"></i> ${message}</div>`;
    }
}

// Tab switching function
function switchTab(tabName) {
    // Hide all tabs
    document.querySelectorAll('.tab-content').forEach(tab => {
        tab.classList.remove('active');
    });
    
    // Remove active class from all buttons
    document.querySelectorAll('.tab-button').forEach(button => {
        button.classList.remove('active');
    });
    
    // Show selected tab
    document.getElementById(`${tabName}-tab`).classList.add('active');
    
    // Activate selected button
    event.target.classList.add('active');
}

// Initialize dashboard when page loads
document.addEventListener('DOMContentLoaded', () => {
    new ThreatDashboard();
});