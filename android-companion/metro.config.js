// Monorepo: the companion imports the shared scanner core from
// ../core/scanner.js (also used by the Node CLI). Watch the parent folder
// so Metro can resolve and hot-reload it.
const path = require('path');
const { getDefaultConfig } = require('expo/metro-config');

const config = getDefaultConfig(__dirname);
config.watchFolders = [path.resolve(__dirname, '..')];

module.exports = config;
