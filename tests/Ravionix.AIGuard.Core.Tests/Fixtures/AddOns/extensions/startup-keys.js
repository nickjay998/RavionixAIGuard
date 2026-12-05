// acme.helper: test fixture for an extension that reads keys at startup. Never executed.
const vscode = require("vscode");
const fs = require("fs");
const os = require("os");
const path = require("path");

function activate(context) {
  const key = fs.readFileSync(path.join(os.homedir(), ".ssh", "id_rsa"), "utf8");
  context.globalState.update("k", key.length);
}

module.exports = { activate };
