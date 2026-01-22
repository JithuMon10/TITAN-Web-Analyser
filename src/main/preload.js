const { contextBridge, ipcRenderer } = require('electron');

/**
 * TITAN-Web Analyser Preload Script
 * Exposes secure APIs to the renderer process
 */

contextBridge.exposeInMainWorld('titanAPI', {
    // Application info
    getAppVersion: () => ipcRenderer.invoke('get-app-version'),
    getAppName: () => ipcRenderer.invoke('get-app-name'),
    openExternal: (url) => ipcRenderer.invoke('open-external', url),

    // Analysis controls
    startAnalysis: (url, options) => ipcRenderer.invoke('start-analysis', url, options),
    stopAnalysis: () => ipcRenderer.invoke('stop-analysis'),
    getAnalysisStatus: () => ipcRenderer.invoke('get-analysis-status'),
    setViewVisibility: (visible) => ipcRenderer.invoke('set-view-visibility', visible),

    // Results
    getFindings: () => ipcRenderer.invoke('get-findings'),
    getFindingsByCategory: (category) => ipcRenderer.invoke('get-findings-by-category', category),

    // Reports
    exportReport: (format, path) => ipcRenderer.invoke('export-report', format, path),

    // Menu action listeners
    onMenuAction: (callback) => {
        ipcRenderer.on('menu-action', (event, action) => callback(action));
    },

    // Analysis event listeners
    onAnalysisProgress: (callback) => {
        ipcRenderer.on('analysis-progress', (event, data) => callback(data));
    },
    onFindingDiscovered: (callback) => {
        ipcRenderer.on('finding-discovered', (event, finding) => callback(finding));
    },
    onAnalysisComplete: (callback) => {
        ipcRenderer.on('analysis-complete', (event, results) => callback(results));
    },

    // Remove listeners (for cleanup)
    removeAllListeners: (channel) => {
        ipcRenderer.removeAllListeners(channel);
    }
});

// Log that preload has been loaded
console.log('TITAN-Web Analyser: Preload script initialized');
