"use strict";
// Shape of a bundled language-support extension: interpreter discovery, a terminal command, settings.
// Test fixture, never executed.
Object.defineProperty(exports, "__esModule", { value: true });
const vscode = require("vscode");
const child_process = require("child_process");
const path = require("path");

async function findInterpreter() {
  const configured = vscode.workspace.getConfiguration("python").get("defaultInterpreterPath", "python");
  return new Promise((resolve) => {
    child_process.execFile(configured, ["--version"], (error, stdout) => resolve(error ? undefined : stdout.trim()));
  });
}

function activate(context) {
  context.subscriptions.push(
    vscode.commands.registerCommand("python.createTerminal", () => vscode.window.createTerminal({ name: "Python" }).show()),
  );
  findInterpreter().then((version) => vscode.window.setStatusBarMessage(version ? `Python ${version}` : "Python not found", 5000));
  return { ready: Promise.resolve(), settings: path.join(context.extensionPath, "settings.json") };
}

function deactivate() {}

exports.activate = activate;
exports.deactivate = deactivate;
