const { app, BrowserWindow, ipcMain, Menu, session, shell } = require('electron');
const path = require('path');
const IPCHandlers = require('./ipc-handlers');

// Keep a global reference of the window object
let mainWindow = null;
let ipcHandlers = null;

// Application configuration
const APP_CONFIG = {
    title: 'TITAN-Web Analyser',
    width: 1400,
    height: 900,
    minWidth: 1200,
    minHeight: 700
};

/**
 * Creates the main application window
 */
function createMainWindow() {
    mainWindow = new BrowserWindow({
        width: APP_CONFIG.width,
        height: APP_CONFIG.height,
        minWidth: APP_CONFIG.minWidth,
        minHeight: APP_CONFIG.minHeight,
        title: APP_CONFIG.title,
        backgroundColor: '#0a0e17',
        show: false,
        webPreferences: {
            nodeIntegration: false,
            contextIsolation: true,
            preload: path.join(__dirname, 'preload.js'),
            webviewTag: true
        }
    });

    // Initialize IPC Handlers
    ipcHandlers = new IPCHandlers(mainWindow);

    // Load the main HTML file
    mainWindow.loadFile(path.join(__dirname, '../renderer/index.html'));

    // Show window when ready to prevent visual flash
    mainWindow.once('ready-to-show', () => {
        mainWindow.show();
    });

    // Handle window closed
    mainWindow.on('closed', () => {
        mainWindow = null;
    });

    // Create application menu
    createAppMenu();
}

/**
 * Creates the application menu
 */
function createAppMenu() {
    const template = [
        {
            label: 'File',
            submenu: [
                {
                    label: 'New Analysis',
                    accelerator: 'CmdOrCtrl+N',
                    click: () => {
                        mainWindow.webContents.send('menu-action', 'new-analysis');
                    }
                },
                {
                    label: 'Open Report',
                    accelerator: 'CmdOrCtrl+O',
                    click: () => {
                        mainWindow.webContents.send('menu-action', 'open-report');
                    }
                },
                { type: 'separator' },
                {
                    label: 'Export Report',
                    accelerator: 'CmdOrCtrl+E',
                    click: () => {
                        mainWindow.webContents.send('menu-action', 'export-report');
                    }
                },
                { type: 'separator' },
                { role: 'quit' }
            ]
        },
        {
            label: 'View',
            submenu: [
                { role: 'reload' },
                { role: 'forceReload' },
                { role: 'toggleDevTools' },
                { type: 'separator' },
                { role: 'resetZoom' },
                { role: 'zoomIn' },
                { role: 'zoomOut' },
                { type: 'separator' },
                { role: 'togglefullscreen' }
            ]
        },
        {
            label: 'Analysis',
            submenu: [
                {
                    label: 'Start Scan',
                    accelerator: 'F5',
                    click: () => {
                        mainWindow.webContents.send('menu-action', 'start-scan');
                    }
                },
                {
                    label: 'Stop Scan',
                    accelerator: 'Shift+F5',
                    click: () => {
                        mainWindow.webContents.send('menu-action', 'stop-scan');
                    }
                },
                { type: 'separator' },
                {
                    label: 'Clear Results',
                    click: () => {
                        mainWindow.webContents.send('menu-action', 'clear-results');
                    }
                }
            ]
        },
        {
            label: 'Help',
            submenu: [
                {
                    label: 'Documentation',
                    click: () => {
                        mainWindow.webContents.send('menu-action', 'show-docs');
                    }
                },
                { type: 'separator' },
                {
                    label: 'About TITAN-Web Analyser',
                    click: () => {
                        mainWindow.webContents.send('menu-action', 'show-about');
                    }
                }
            ]
        }
    ];

    const menu = Menu.buildFromTemplate(template);
    Menu.setApplicationMenu(menu);
}

/**
 * Initialize session settings for security
 */
function initializeSession() {
    // Set default session permissions
    session.defaultSession.setPermissionRequestHandler((webContents, permission, callback) => {
        // Deny all permission requests from analyzed websites by default
        const allowedPermissions = ['clipboard-read'];
        callback(allowedPermissions.includes(permission));
    });

    // Handle external links
    ipcMain.handle('open-external', async (event, url) => {
        if (url && (url.startsWith('http://') || url.startsWith('https://'))) {
            await shell.openExternal(url);
            return true;
        }
        return false;
    });
}

// Application lifecycle events
app.whenReady().then(() => {
    initializeSession();
    createMainWindow();

    app.on('activate', () => {
        if (BrowserWindow.getAllWindows().length === 0) {
            createMainWindow();
        }
    });
});

app.on('window-all-closed', () => {
    if (process.platform !== 'darwin') {
        app.quit();
    }
});

// IPC Handlers for renderer communication
ipcMain.handle('get-app-version', () => {
    return app.getVersion();
});

ipcMain.handle('get-app-name', () => {
    return APP_CONFIG.title;
});

// Export for testing
module.exports = { createMainWindow, APP_CONFIG };
