const { contextBridge } = require("electron");

contextBridge.exposeInMainWorld("lurelensDesktop", {
  platform: process.platform,
});
